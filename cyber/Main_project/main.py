"""
═══════════════════════════════════════════════════════════════════════════════
 Neuro-Symbolic Auditor for ISO 27001 Control 8.22
 Main Orchestrator — 5-Stage Pipeline
═══════════════════════════════════════════════════════════════════════════════

Pipeline Flow:
  ┌─────────────┐     ┌──────────────────┐     ┌──────────────────┐
  │  Raw Config  │────▶│  Stage 1: Cache   │────▶│  Stage 2: LLM    │
  │  (Input A)   │     │  (SHA-256 check)  │     │  (Fact Extract)  │
  └─────────────┘     └──────────────────┘     └──────────────────┘
                              │ hit                      │
                              ▼                          ▼
                       NetworkFacts  ◀───────────  NetworkFacts
                              │
                              ▼
                  ┌──────────────────────┐
                  │  Stage 3: Z3 Compile  │
                  │  (Symbolic Network)   │
                  └──────────────────────┘
                              │
  ┌──────────────┐            ▼
  │ Audit Policy │───▶ ┌──────────────────────┐
  │  (Input B)   │     │  Stage 4: BMC Check   │
  └──────────────┘     │  (K-Hop Reachability) │
                       └──────────────────────┘
                              │
                              ▼
                  ┌──────────────────────┐
                  │  Stage 5: Reporting   │
                  │  (Evidence / NCR)     │
                  └──────────────────────┘

Usage:
  # With LLM extraction (requires API key):
  python main.py --config sample_data/sample_config.txt \\
                 --policy sample_data/audit_policy.json \\
                 --provider openai

  # With pre-extracted facts (no LLM needed):
  python main.py --facts sample_data/extracted_facts.json \\
                 --policy sample_data/audit_policy.json

  # Demo mode (built-in example):
  python main.py --demo
"""

from __future__ import annotations
import argparse
import json
import logging
import sys
from pathlib import Path

# Ensure project root is on path
sys.path.insert(0, str(Path(__file__).parent))

from config import (
    LLM_PROVIDER,
    OPENAI_API_KEY,
    ANTHROPIC_API_KEY,
    GEMINI_API_KEY,
    DEEPSEEK_API_KEY,
    MAX_HOPS,
    REPORTS_DIR,
)
from schemas import AuditPolicy, ComplianceStatus, NetworkFacts
from stage1_cache import ExtractionCache
from stage2_extractor import extract_facts_via_llm, load_facts_from_json
from stage3_compiler import SymbolicNetwork
from stage4_checker import BoundedModelChecker
from stage5_reporter import (
    generate_json_report,
    generate_markdown_report,
    generate_ncr_via_llm,
    print_terminal_report,
)

logger = logging.getLogger("auditor")


# ═══════════════════════════════════════════════════════════════════════════════
#  Pipeline Orchestrator
# ═══════════════════════════════════════════════════════════════════════════════

def run_pipeline(
    raw_config: str | None = None,
    facts_path: str | None = None,
    policy_path: str | None = None,
    policy_dict: dict | None = None,
    provider: str = "openai",
    api_key: str = "",
    model: str | None = None,
    max_hops: int = MAX_HOPS,
    use_cache: bool = True,
    generate_ncr: bool = False,
    source_file: str = "",
) -> None:
    """
    Execute the full 5-stage audit pipeline.

    Args:
        raw_config:   Raw network config text (triggers LLM extraction).
        facts_path:   Path to pre-extracted NetworkFacts JSON (skips LLM).
        policy_path:  Path to audit policy JSON file.
        policy_dict:  Audit policy as a Python dict (alternative to file).
        provider (str):     LLM provider ("openai", "anthropic", or "gemini").
        api_key:      API key for the LLM provider.
        model:        LLM model name override.
        max_hops:     Maximum K-hop depth for bounded model checking.
        use_cache:    Whether to use the SHA-256 extraction cache.
        generate_ncr: Whether to generate LLM-enhanced NCR for failures.
        source_file:  Original config file path (for cache metadata).
    """

    print("\n" + "═" * 72)
    print("  NEURO-SYMBOLIC AUDITOR — ISO 27001 Control 8.22")
    print("  Segregation of Networks — Bounded Model Checking")
    print("═" * 72 + "\n")

    # ── Load Audit Policy (Input B) ─────────────────────────────────────
    if policy_path:
        logger.info(f"Loading audit policy from {policy_path}")
        policy = AuditPolicy.from_json(policy_path)
    elif policy_dict:
        policy = AuditPolicy.from_dict(policy_dict)
    else:
        raise ValueError("No audit policy provided (--policy or policy_dict)")

    print(f"  [Input B] Loaded {len(policy.audit_policies)} audit rules.\n")

    # ── Stage 1 + 2: Obtain NetworkFacts ────────────────────────────────
    facts: NetworkFacts
    config_hash = ""

    if facts_path:
        # Direct facts loading (bypass LLM entirely)
        print("  [Stage 1] Skipped (pre-extracted facts provided).")
        print(f"  [Stage 2] Loading facts from {facts_path}...")
        facts = load_facts_from_json(facts_path)

    elif raw_config:
        cache = ExtractionCache()

        if use_cache:
            # Stage 1: Check cache
            print("  [Stage 1] Computing SHA-256 hash of configuration...")
            config_hash, cached_facts = cache.lookup(raw_config)
            print(f"            Hash: {config_hash[:16]}...")

            if cached_facts is not None:
                print("            ✔ Cache HIT — loading extracted facts instantly.")
                facts = cached_facts
            else:
                print("            ✘ Cache MISS — sending to LLM for extraction.\n")
                # Stage 2: LLM extraction
                print(f"  [Stage 2] Extracting network facts via {provider}...")
                facts = extract_facts_via_llm(
                    raw_config, provider=provider, api_key=api_key, model=model
                )
                # Update cache
                cache.store(config_hash, facts, source_file=source_file)
                print("            ✔ Facts cached for future runs.")
        else:
            # Stage 2 without cache
            print("  [Stage 1] Skipped (caching disabled).")
            print(f"  [Stage 2] Extracting network facts via {provider}...")
            facts = extract_facts_via_llm(
                raw_config, provider=provider, api_key=api_key, model=model
            )
    else:
        raise ValueError(
            "No input provided. Supply --config (raw config) or --facts (pre-extracted JSON)."
        )

    print(f"\n  NetworkFacts Summary:")
    print(f"    Nodes:  {facts.nodes}")
    print(f"    Routes: {len(facts.routes)}")
    print(f"    ACLs:   {len(facts.acls)}\n")

    # ── Stage 3: Symbolic Compilation ───────────────────────────────────
    print(f"  [Stage 3] Compiling network into Z3 SMT solver...")
    network = SymbolicNetwork(facts)
    print(f"            ✔ {len(facts.nodes)} nodes, "
          f"{len(facts.routes)} route assertions, "
          f"{len(facts.acls)} ACL assertions loaded.\n")

    # ── Stage 4: Bounded Model Checking ─────────────────────────────────
    print(f"  [Stage 4] Running bounded model checking (max {max_hops} hops)...")
    checker = BoundedModelChecker(network, max_hops=max_hops)
    report = checker.run_audit(policy)
    report.config_hash = config_hash
    print()

    # ── Stage 5: Reporting ──────────────────────────────────────────────
    print("  [Stage 5] Generating audit evidence...\n")

    # Console report
    print_terminal_report(report)

    # Markdown report
    md_text = generate_markdown_report(report)
    print(f"  📄 Markdown report saved to {REPORTS_DIR}/")

    # JSON report
    generate_json_report(report)
    print(f"  📄 JSON report saved to {REPORTS_DIR}/")

    # Optional: LLM-enhanced NCR for non-compliant findings
    if generate_ncr and api_key:
        for v in report.verdicts:
            if v.compliance == ComplianceStatus.NON_COMPLIANT and v.attack_path:
                print(f"\n  [Stage 5] Generating NCR for {v.rule_id} via LLM...")
                ncr = generate_ncr_via_llm(
                    v, provider=provider, api_key=api_key, model=model
                )
                ncr_path = REPORTS_DIR / f"NCR_{v.rule_id}.md"
                with open(ncr_path, "w", encoding="utf-8") as f:
                    f.write(ncr)
                print(f"            ✔ NCR saved to {ncr_path}")

    print()
    return report


# ═══════════════════════════════════════════════════════════════════════════════
#  DEMO MODE — Built-in Example (No LLM Required)
# ═══════════════════════════════════════════════════════════════════════════════

def run_demo():
    """
    Run a self-contained demo with hardcoded network facts and audit policy.
    Demonstrates all edge cases without needing an LLM API key.

    Network Topology:
      Guest ──route──▶ TGW ──route──▶ Prod
      Mgmt  ──route──▶ Prod

    ACLs:
      Guest → TGW:  port 443 ALLOW
      TGW   → Prod: port 443 ALLOW
      Mgmt  → Prod: port  22 ALLOW (SSH management)
      (everything else: implicit deny)

    Expected Audit Results:
      8.22-01: Guest→Prod ANY  → should be UNSAT (isolated) → FAIL
               (transitive bypass via TGW on port 443!)
      8.22-02: Mgmt→Prod  22  → should be SAT (connected)  → PASS
      8.22-03: Guest→Mgmt ANY → should be UNSAT (isolated)  → PASS
      8.22-04: Prod→Guest ANY → should be UNSAT (no reverse) → PASS
    """

    print("\n  🎯 DEMO MODE — Using built-in network topology\n")

    # Pre-built NetworkFacts (what the LLM would produce)
    facts = NetworkFacts.from_dict({
        "nodes": ["Guest", "Mgmt", "Prod", "TGW"],
        "routes": [
            {"src": "Guest", "dst": "TGW"},
            {"src": "TGW", "dst": "Prod"},
            {"src": "Mgmt", "dst": "Prod"},
        ],
        "acls": [
            {"src": "Guest", "dst": "TGW", "port": 443, "action": "allow"},
            {"src": "TGW", "dst": "Prod", "port": 443, "action": "allow"},
            {"src": "Mgmt", "dst": "Prod", "port": 22, "action": "allow"},
        ],
    })

    # Audit policy
    policy = AuditPolicy.from_dict({
        "audit_policies": [
            {
                "rule_id": "8.22-01",
                "source_zone": "Guest",
                "destination_zone": "Prod",
                "target_port": "ANY",
                "expected_result": "UNSAT",
                "description": "Guest network must be strictly isolated from Production.",
            },
            {
                "rule_id": "8.22-02",
                "source_zone": "Mgmt",
                "destination_zone": "Prod",
                "target_port": 22,
                "expected_result": "SAT",
                "description": "Management is explicitly allowed to SSH to Production.",
            },
            {
                "rule_id": "8.22-03",
                "source_zone": "Guest",
                "destination_zone": "Mgmt",
                "target_port": "ANY",
                "expected_result": "UNSAT",
                "description": "Guest network must be isolated from Management.",
            },
            {
                "rule_id": "8.22-04",
                "source_zone": "Prod",
                "destination_zone": "Guest",
                "target_port": "ANY",
                "expected_result": "UNSAT",
                "description": "Production must not have reverse path to Guest (directionality check).",
            },
        ]
    })

    # Run pipeline with pre-built facts
    print(f"  NetworkFacts Summary:")
    print(f"    Nodes:  {facts.nodes}")
    print(f"    Routes: {len(facts.routes)}")
    print(f"    ACLs:   {len(facts.acls)}\n")

    print(f"  [Stage 3] Compiling network into Z3 SMT solver...")
    network = SymbolicNetwork(facts)
    print(f"            ✔ Compiled.\n")

    print(f"  [Stage 4] Running bounded model checking (max {MAX_HOPS} hops)...")
    checker = BoundedModelChecker(network, max_hops=MAX_HOPS)
    report = checker.run_audit(policy)
    print()

    print("  [Stage 5] Generating audit evidence...\n")
    print_terminal_report(report)
    md_text = generate_markdown_report(report)
    generate_json_report(report)
    print(f"  📄 Reports saved to {REPORTS_DIR}/\n")

    return report


# ═══════════════════════════════════════════════════════════════════════════════
#  CLI Entry Point
# ═══════════════════════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Neuro-Symbolic Auditor for ISO 27001 Control 8.22",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Demo mode (no API key needed):
  python main.py --demo

  # With pre-extracted facts:
  python main.py --facts sample_data/extracted_facts.json \\
                 --policy sample_data/audit_policy.json

  # With raw config + LLM extraction:
  python main.py --config sample_data/sample_config.txt \\
                 --policy sample_data/audit_policy.json \\
                 --provider openai
        """,
    )

    parser.add_argument(
        "--demo", action="store_true",
        help="Run built-in demo (no API key required)",
    )
    parser.add_argument(
        "--config", type=str,
        help="Path to raw network configuration file (Input A)",
    )
    parser.add_argument(
        "--facts", type=str,
        help="Path to pre-extracted NetworkFacts JSON (skips LLM)",
    )
    parser.add_argument(
        "--policy", type=str,
        help="Path to audit policy JSON file (Input B)",
    )
    parser.add_argument(
        "--provider", type=str, default=LLM_PROVIDER,
        choices=["openai", "anthropic", "gemini", "deepseek"],
        help="LLM provider for fact extraction",
    )
    parser.add_argument(
        "--api-key", type=str, default="",
        help="API key (or set OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY / DEEPSEEK_API_KEY env var)",
    )
    parser.add_argument(
        "--model", type=str, default=None,
        help="LLM model name override",
    )
    parser.add_argument(
        "--max-hops", type=int, default=MAX_HOPS,
        help=f"Maximum hop depth for reachability (default: {MAX_HOPS})",
    )
    parser.add_argument(
        "--no-cache", action="store_true",
        help="Disable SHA-256 extraction cache",
    )
    parser.add_argument(
        "--ncr", action="store_true",
        help="Generate LLM-enhanced Non-Conformity Reports for failures",
    )
    parser.add_argument(
        "--verbose", "-v", action="store_true",
        help="Enable verbose logging",
    )

    args = parser.parse_args()

    # Configure logging
    log_level = logging.DEBUG if args.verbose else logging.INFO
    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    if args.demo:
        run_demo()
        return

    api_key = args.api_key
    if not api_key:
        if args.provider == "openai":
            api_key = OPENAI_API_KEY
        elif args.provider == "anthropic":
            api_key = ANTHROPIC_API_KEY
        elif args.provider == "gemini":
            api_key = GEMINI_API_KEY
        else:
            api_key = DEEPSEEK_API_KEY

    # Load raw config if provided
    raw_config = None
    if args.config:
        with open(args.config, "r", encoding="utf-8") as f:
            raw_config = f.read()

    run_pipeline(
        raw_config=raw_config,
        facts_path=args.facts,
        policy_path=args.policy,
        provider=args.provider,
        api_key=api_key,
        model=args.model,
        max_hops=args.max_hops,
        use_cache=not args.no_cache,
        generate_ncr=args.ncr,
        source_file=args.config or "",
    )


if __name__ == "__main__":
    main()
