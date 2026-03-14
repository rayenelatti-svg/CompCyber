"""
═══════════════════════════════════════════════════════════════════════════════
 STAGE 5: Agentic Reporting (Audit Evidence)
═══════════════════════════════════════════════════════════════════════════════

Purpose:
  Generate compliance evidence in Markdown and JSON formats.

  - COMPLIANT verdicts produce a verification certificate citing the
    mathematical proof (Z3 UNSAT = no path exists, or SAT = expected
    connectivity confirmed).

  - NON-COMPLIANT verdicts produce an ISO 27001 Non-Conformity Report
    with the attack path extracted from Z3's satisfying model. If an
    LLM is available, the raw attack path is enriched with a human-
    readable remediation narrative.
"""

from __future__ import annotations
import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from schemas import AuditReport, AuditVerdict, ComplianceStatus
from config import REPORTS_DIR

logger = logging.getLogger(__name__)


# ═══════════════════════════════════════════════════════════════════════════════
#  Terminal / Console Report
# ═══════════════════════════════════════════════════════════════════════════════

# ANSI color codes for terminal output
_GREEN = "\033[92m"
_RED = "\033[91m"
_YELLOW = "\033[93m"
_CYAN = "\033[96m"
_BOLD = "\033[1m"
_RESET = "\033[0m"


def print_terminal_report(report: AuditReport) -> None:
    """Print a colorized summary to the terminal."""
    print()
    print(f"{_BOLD}{'═' * 72}{_RESET}")
    print(f"{_BOLD}  ISO 27001 Control 8.22 — Network Segregation Audit Report{_RESET}")
    print(f"  Timestamp : {report.timestamp}")
    if report.config_hash:
        print(f"  Config SHA: {report.config_hash[:16]}...")
    print(f"{_BOLD}{'═' * 72}{_RESET}")
    print()

    for v in report.verdicts:
        status_icon = (
            f"{_GREEN}✔ COMPLIANT{_RESET}"
            if v.compliance == ComplianceStatus.COMPLIANT
            else f"{_RED}✘ NON-COMPLIANT{_RESET}"
        )
        print(f"  {_CYAN}[{v.rule_id}]{_RESET} {v.description}")
        print(f"    {v.source_zone} → {v.destination_zone}  port={v.target_port}")
        print(f"    Expected: {v.expected_result}  |  Actual: {v.actual_result}  |  {status_icon}")
        if v.attack_path:
            path_str = " → ".join(v.attack_path)
            print(f"    {_RED}Attack Path: {path_str}{_RESET}")
        if v.explanation:
            print(f"    {_YELLOW}{v.explanation}{_RESET}")
        print()

    # Overall
    overall_icon = (
        f"{_GREEN}{_BOLD}✔ OVERALL: COMPLIANT{_RESET}"
        if report.overall_compliance == ComplianceStatus.COMPLIANT
        else f"{_RED}{_BOLD}✘ OVERALL: NON-COMPLIANT{_RESET}"
    )
    print(f"{'─' * 72}")
    print(f"  {overall_icon}")
    passed = sum(1 for v in report.verdicts if v.compliance == ComplianceStatus.COMPLIANT)
    total = len(report.verdicts)
    print(f"  {passed}/{total} rules passed")
    print(f"{'═' * 72}")
    print()


# ═══════════════════════════════════════════════════════════════════════════════
#  Markdown Report
# ═══════════════════════════════════════════════════════════════════════════════

def generate_markdown_report(
    report: AuditReport,
    output_path: Optional[Path] = None,
) -> str:
    """
    Generate a Markdown audit evidence document.

    Returns the Markdown string and optionally writes to disk.
    """
    lines = []
    lines.append("# ISO 27001 Control 8.22 — Network Segregation Audit Report\n")
    lines.append(f"**Audit Timestamp:** {report.timestamp}  ")
    if report.config_hash:
        lines.append(f"**Configuration SHA-256:** `{report.config_hash}`  ")
    lines.append(f"**Overall Compliance:** **{report.overall_compliance.value}**\n")

    lines.append("---\n")
    lines.append("## Detailed Findings\n")

    for v in report.verdicts:
        emoji = "✅" if v.compliance == ComplianceStatus.COMPLIANT else "❌"
        lines.append(f"### {emoji} {v.rule_id}: {v.description}\n")
        lines.append("| Field | Value |")
        lines.append("|-------|-------|")
        lines.append(f"| Source Zone | {v.source_zone} |")
        lines.append(f"| Destination Zone | {v.destination_zone} |")
        lines.append(f"| Target Port | {v.target_port} |")
        lines.append(f"| Expected Result | {v.expected_result} |")
        lines.append(f"| Actual Result | {v.actual_result} |")
        lines.append(f"| Compliance | **{v.compliance.value}** |")
        lines.append("")

        if v.attack_path:
            path_str = " → ".join(v.attack_path)
            lines.append(f"**Attack Path Discovered:** `{path_str}`\n")

        if v.explanation:
            lines.append(f"> {v.explanation}\n")

        lines.append("")

    # Summary table
    lines.append("---\n")
    lines.append("## Summary\n")
    lines.append("| Rule ID | Zone Path | Port | Expected | Actual | Status |")
    lines.append("|---------|-----------|------|----------|--------|--------|")
    for v in report.verdicts:
        status = "✅ PASS" if v.compliance == ComplianceStatus.COMPLIANT else "❌ FAIL"
        lines.append(
            f"| {v.rule_id} | {v.source_zone} → {v.destination_zone} | "
            f"{v.target_port} | {v.expected_result} | {v.actual_result} | {status} |"
        )
    lines.append("")

    passed = sum(1 for v in report.verdicts if v.compliance == ComplianceStatus.COMPLIANT)
    total = len(report.verdicts)
    lines.append(f"\n**Result: {passed}/{total} controls verified.**\n")

    if report.overall_compliance == ComplianceStatus.COMPLIANT:
        lines.append(
            "> **Control 8.22 Technical Verification: COMPLIANT.**  \n"
            "> Mathematical proof of network segregation established via "
            "Z3 SMT Solver bounded model checking.\n"
        )
    else:
        lines.append(
            "> **Control 8.22 Technical Verification: NON-COMPLIANT.**  \n"
            "> One or more network segregation requirements are violated. "
            "See attack paths above for remediation guidance.\n"
        )

    lines.append("---\n")
    lines.append(
        "*Report generated by Neuro-Symbolic Auditor for ISO 27001 Control 8.22*\n"
    )

    md_text = "\n".join(lines)

    if output_path is None:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        output_path = REPORTS_DIR / f"audit_report_{ts}.md"

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(md_text)

    logger.info(f"[Stage 5] Markdown report written to {output_path}")
    return md_text


# ═══════════════════════════════════════════════════════════════════════════════
#  JSON Report
# ═══════════════════════════════════════════════════════════════════════════════

def generate_json_report(
    report: AuditReport,
    output_path: Optional[Path] = None,
) -> dict:
    """Serialize the AuditReport to JSON and optionally write to disk."""
    data = {
        "iso_control": "8.22",
        "control_name": "Segregation of Networks",
        "timestamp": report.timestamp,
        "config_hash": report.config_hash,
        "overall_compliance": report.overall_compliance.value,
        "verdicts": [
            {
                "rule_id": v.rule_id,
                "description": v.description,
                "source_zone": v.source_zone,
                "destination_zone": v.destination_zone,
                "target_port": v.target_port,
                "expected_result": v.expected_result,
                "actual_result": v.actual_result,
                "compliance": v.compliance.value,
                "attack_path": v.attack_path,
                "explanation": v.explanation,
            }
            for v in report.verdicts
        ],
    }

    if output_path is None:
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        output_path = REPORTS_DIR / f"audit_report_{ts}.json"

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    logger.info(f"[Stage 5] JSON report written to {output_path}")
    return data


# ═══════════════════════════════════════════════════════════════════════════════
#  LLM-Enhanced Non-Conformity Report (Optional)
# ═══════════════════════════════════════════════════════════════════════════════

def generate_ncr_via_llm(
    verdict: AuditVerdict,
    provider: str = "openai",
    api_key: str = "",
    model: Optional[str] = None,
) -> str:
    """
    Pass the attack path to the LLM to generate a human-readable
    ISO 27001 Non-Conformity Report (NCR) with remediation steps.

    Only called for NON-COMPLIANT verdicts with attack paths.
    """
    from config import OPENAI_MODEL, ANTHROPIC_MODEL

    prompt = f"""You are an ISO 27001 auditor. Generate a formal Non-Conformity Report (NCR)
for the following finding:

Control: ISO 27001 Control 8.22 — Segregation of Networks
Rule ID: {verdict.rule_id}
Description: {verdict.description}
Source Zone: {verdict.source_zone}
Destination Zone: {verdict.destination_zone}
Target Port: {verdict.target_port}
Expected: {verdict.expected_result} (network should be {'isolated' if verdict.expected_result == 'UNSAT' else 'connected'})
Actual: {verdict.actual_result}
Attack Path: {' → '.join(verdict.attack_path) if verdict.attack_path else 'N/A'}

Generate the NCR with these sections:
1. Non-Conformity Description
2. Evidence (reference the Z3 solver mathematical proof)
3. Risk Assessment (what could be exploited)
4. Recommended Corrective Actions
5. Timeline for Remediation

Be specific and reference the actual zones and attack path."""

    try:
        if provider == "openai":
            from openai import OpenAI
            client = OpenAI(api_key=api_key)
            model = model or OPENAI_MODEL
            response = client.chat.completions.create(
                model=model,
                temperature=0.3,
                messages=[{"role": "user", "content": prompt}],
            )
            return response.choices[0].message.content

        elif provider == "anthropic":
            import anthropic
            client = anthropic.Anthropic(api_key=api_key)
            model = model or ANTHROPIC_MODEL
            response = client.messages.create(
                model=model,
                max_tokens=2048,
                temperature=0.3,
                messages=[{"role": "user", "content": prompt}],
            )
            return response.content[0].text

    except Exception as e:
        logger.warning(f"[Stage 5] LLM NCR generation failed: {e}")
        return (
            f"## Non-Conformity Report (Auto-Generated)\n\n"
            f"**Rule:** {verdict.rule_id}\n"
            f"**Finding:** {verdict.explanation}\n"
            f"**Attack Path:** {' → '.join(verdict.attack_path) if verdict.attack_path else 'N/A'}\n\n"
            f"*LLM-enhanced report unavailable. Please review manually.*\n"
        )
