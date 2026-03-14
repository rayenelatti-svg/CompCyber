"""
Neuro-Symbolic Auditor for ISO 27001 Control 8.22
Data structures, Pydantic schemas, and type definitions.

Separation of Concerns:
  - These schemas define the contract between stages.
  - The LLM produces NetworkFacts; the Z3 solver consumes them.
  - The audit policy is defined by humans and consumed by Stage 4.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional, Union
import json


# ═══════════════════════════════════════════════════════════════════════════════
#  INPUT B: Audit Policy Schema
# ═══════════════════════════════════════════════════════════════════════════════

class ExpectedResult(str, Enum):
    """
    SAT  = Z3 finds a reachability path   → connectivity EXISTS
    UNSAT = Z3 proves no path is possible  → network is ISOLATED
    """
    SAT = "SAT"
    UNSAT = "UNSAT"


@dataclass
class AuditRule:
    """A single ISO 27001 Control 8.22 audit rule."""
    rule_id: str
    source_zone: str
    destination_zone: str
    target_port: Union[int, str]          # int for specific port, "ANY" for wildcard
    expected_result: ExpectedResult
    description: str = ""

    def port_as_int(self) -> Optional[int]:
        """Return port as int, or None if ANY."""
        if isinstance(self.target_port, int):
            return self.target_port
        if isinstance(self.target_port, str) and self.target_port.upper() == "ANY":
            return None
        return int(self.target_port)


@dataclass
class AuditPolicy:
    """Collection of audit rules loaded from JSON."""
    audit_policies: List[AuditRule] = field(default_factory=list)

    @classmethod
    def from_json(cls, path: str) -> "AuditPolicy":
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
        rules = []
        for r in data.get("audit_policies", []):
            rules.append(AuditRule(
                rule_id=r["rule_id"],
                source_zone=r["source_zone"],
                destination_zone=r["destination_zone"],
                target_port=r["target_port"],
                expected_result=ExpectedResult(r["expected_result"]),
                description=r.get("description", ""),
            ))
        return cls(audit_policies=rules)

    @classmethod
    def from_dict(cls, data: dict) -> "AuditPolicy":
        rules = []
        for r in data.get("audit_policies", []):
            rules.append(AuditRule(
                rule_id=r["rule_id"],
                source_zone=r["source_zone"],
                destination_zone=r["destination_zone"],
                target_port=r["target_port"],
                expected_result=ExpectedResult(r["expected_result"]),
                description=r.get("description", ""),
            ))
        return cls(audit_policies=rules)


# ═══════════════════════════════════════════════════════════════════════════════
#  STAGE 2 OUTPUT: Structured Network Facts (LLM → Z3 contract)
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class Route:
    """A Layer-3 routing adjacency between two zones/nodes."""
    src: str
    dst: str


@dataclass
class ACLEntry:
    """A firewall / security-group rule."""
    src: str
    dst: str
    port: Union[int, str]   # specific port or "ANY"
    action: str             # "allow" or "deny"

    def port_as_int(self) -> Optional[int]:
        if isinstance(self.port, int):
            return self.port
        if isinstance(self.port, str) and self.port.upper() == "ANY":
            return None
        return int(self.port)


@dataclass
class NetworkFacts:
    """
    The structured output produced by the LLM (Stage 2).
    This is the ONLY data the Z3 solver receives.
    """
    nodes: List[str] = field(default_factory=list)
    routes: List[Route] = field(default_factory=list)
    acls: List[ACLEntry] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "nodes": self.nodes,
            "routes": [{"src": r.src, "dst": r.dst} for r in self.routes],
            "acls": [
                {"src": a.src, "dst": a.dst, "port": a.port, "action": a.action}
                for a in self.acls
            ],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "NetworkFacts":
        nodes = data.get("nodes", [])
        routes = [Route(src=r["src"], dst=r["dst"]) for r in data.get("routes", [])]
        acls = [
            ACLEntry(src=a["src"], dst=a["dst"], port=a["port"], action=a["action"])
            for a in data.get("acls", [])
        ]
        return cls(nodes=nodes, routes=routes, acls=acls)


# ═══════════════════════════════════════════════════════════════════════════════
#  STAGE 4/5 OUTPUT: Audit Verdicts
# ═══════════════════════════════════════════════════════════════════════════════

class ComplianceStatus(str, Enum):
    COMPLIANT = "COMPLIANT"
    NON_COMPLIANT = "NON_COMPLIANT"


@dataclass
class AuditVerdict:
    """Result of a single rule check."""
    rule_id: str
    description: str
    source_zone: str
    destination_zone: str
    target_port: Union[int, str]
    expected_result: str            # "SAT" or "UNSAT"
    actual_result: str              # "SAT" or "UNSAT"
    compliance: ComplianceStatus
    attack_path: Optional[List[str]] = None   # populated when non-compliant & SAT
    explanation: str = ""


@dataclass
class AuditReport:
    """Full audit report across all policy rules."""
    timestamp: str = ""
    config_hash: str = ""
    verdicts: List[AuditVerdict] = field(default_factory=list)
    overall_compliance: ComplianceStatus = ComplianceStatus.COMPLIANT

    def compute_overall(self):
        if any(v.compliance == ComplianceStatus.NON_COMPLIANT for v in self.verdicts):
            self.overall_compliance = ComplianceStatus.NON_COMPLIANT
        else:
            self.overall_compliance = ComplianceStatus.COMPLIANT
