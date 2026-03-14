"""
═══════════════════════════════════════════════════════════════════════════════
 STAGE 1: Cryptographic Caching Layer
═══════════════════════════════════════════════════════════════════════════════

Purpose:
  LLM extraction is expensive and slow. Network configurations are largely
  static between audits. This stage computes a SHA-256 hash of the raw
  config file and checks a local SQLite cache. On cache hit, the previously
  extracted NetworkFacts are returned instantly, bypassing the LLM entirely.

Design Decisions:
  - SQLite over flat JSON for atomicity and concurrent-access safety.
  - The cache key is the SHA-256 digest of the file *content*, not its path,
    so renaming/moving a file doesn't invalidate the cache.
  - Cache entries store the full JSON-serialized NetworkFacts plus a
    timestamp for auditability.
"""

import hashlib
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Tuple

from schemas import NetworkFacts
from config import CACHE_DB_PATH


def _compute_sha256(data: bytes) -> str:
    """Compute SHA-256 hex digest of raw bytes."""
    return hashlib.sha256(data).hexdigest()


class ExtractionCache:
    """SQLite-backed cache keyed by config-file SHA-256."""

    def __init__(self, db_path: Path = CACHE_DB_PATH):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        """Create the cache table if it doesn't exist."""
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS extraction_cache (
                    config_hash  TEXT PRIMARY KEY,
                    facts_json   TEXT    NOT NULL,
                    created_at   TEXT    NOT NULL,
                    source_file  TEXT
                )
            """)
            conn.commit()

    # ─── Public API ──────────────────────────────────────────────────────

    def lookup(self, raw_config: str) -> Tuple[str, Optional[NetworkFacts]]:
        """
        Compute hash of raw_config and look up cached facts.

        Returns:
            (config_hash, NetworkFacts | None)
        """
        config_hash = _compute_sha256(raw_config.encode("utf-8"))

        with sqlite3.connect(str(self.db_path)) as conn:
            row = conn.execute(
                "SELECT facts_json FROM extraction_cache WHERE config_hash = ?",
                (config_hash,),
            ).fetchone()

        if row is not None:
            facts_dict = json.loads(row[0])
            return config_hash, NetworkFacts.from_dict(facts_dict)

        return config_hash, None

    def store(
        self,
        config_hash: str,
        facts: NetworkFacts,
        source_file: str = "",
    ) -> None:
        """Persist extracted facts under the given hash."""
        now = datetime.now(timezone.utc).isoformat()
        facts_json = json.dumps(facts.to_dict(), indent=2)

        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO extraction_cache
                    (config_hash, facts_json, created_at, source_file)
                VALUES (?, ?, ?, ?)
                """,
                (config_hash, facts_json, now, source_file),
            )
            conn.commit()

    def invalidate(self, config_hash: str) -> None:
        """Remove a specific cache entry."""
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute(
                "DELETE FROM extraction_cache WHERE config_hash = ?",
                (config_hash,),
            )
            conn.commit()

    def clear(self) -> None:
        """Wipe the entire cache (useful during development)."""
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute("DELETE FROM extraction_cache")
            conn.commit()

    def stats(self) -> dict:
        """Return basic cache statistics."""
        with sqlite3.connect(str(self.db_path)) as conn:
            count = conn.execute(
                "SELECT COUNT(*) FROM extraction_cache"
            ).fetchone()[0]
        return {"entries": count, "db_path": str(self.db_path)}
