"""
Neuro-Symbolic Auditor for ISO 27001 Control 8.22
Configuration constants and environment setup.
"""

import os
from pathlib import Path

# ─── Project Paths ───────────────────────────────────────────────────────────
PROJECT_ROOT = Path(__file__).parent
CACHE_DIR = PROJECT_ROOT / "cache"
REPORTS_DIR = PROJECT_ROOT / "reports"
SAMPLE_DATA_DIR = PROJECT_ROOT / "sample_data"

# Ensure directories exist
CACHE_DIR.mkdir(exist_ok=True)
REPORTS_DIR.mkdir(exist_ok=True)

# ─── Cache Settings ──────────────────────────────────────────────────────────
CACHE_DB_PATH = CACHE_DIR / "extraction_cache.db"

# ─── LLM Settings ───────────────────────────────────────────────────────────
# Supports "openai", "anthropic", "gemini", or "deepseek"
LLM_PROVIDER = os.getenv("LLM_PROVIDER", "deepseek")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "")
DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY", "")
OPENAI_MODEL = os.getenv("OPENAI_MODEL", "gpt-4o")
ANTHROPIC_MODEL = os.getenv("ANTHROPIC_MODEL", "claude-sonnet-4-20250514")      
GEMINI_MODEL = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")
DEEPSEEK_MODEL = os.getenv("DEEPSEEK_MODEL", "deepseek-chat")

# ─── Z3 / Bounded Model Checking Settings ───────────────────────────────────
MAX_HOPS = 3  # Maximum transitive path depth for reachability analysis

# ─── Report Settings ────────────────────────────────────────────────────────
REPORT_FORMAT = "markdown"  # "markdown" or "json"
