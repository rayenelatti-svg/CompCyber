"""
═══════════════════════════════════════════════════════════════════════════════
 STAGE 4: Bounded Model Checking (The Audit Math)
═══════════════════════════════════════════════════════════════════════════════

Purpose:
  Implement K-Hop reachability checking to detect both direct and
  TRANSITIVE BYPASS paths between network zones. This catches scenarios
  like Guest → Mgmt → Prod even when Guest → Prod is directly blocked.

Algorithm (Recursive Reachability):
  Base Case (k=0): src == dst  (trivially reachable to self)
  1-Hop    (k=1): has_route(src, dst) ∧ sg_allows(src, dst, port)
  K-Hop    (k>1): ∃ mid ∈ Nodes:
                     reachable(src, mid, port, 1) ∧
                     reachable(mid, dst, port, k-1)

  We check up to MAX_HOPS (default 3) to bound the state space.

Edge Cases Handled:
  1. THE BLACKHOLE: ACL allows port 22, but no route exists.
     → has_route is False → hop is blocked → UNSAT (correctly isolated).

  2. TRANSITIVE BYPASS: Direct path blocked, but Guest→TGW→Prod exists.
     → K-Hop with k≥2 discovers the intermediate node TGW.

  3. PORT-SPECIFIC vs ANY: "ANY" port queries check the wildcard marker
     (-1) OR the specific port allowance.
"""

from __future__ import annotations
import logging
from copy import deepcopy
from typing import Dict, List, Optional, Tuple, Union

from z3 import (
    And,
    BoolVal,
    Exists,
    IntVal,
    Not,
    Or,
    Solver,
    sat,
    unsat,
    unknown,
)

from schemas import (
    AuditPolicy,
    AuditReport,
    AuditRule,
    AuditVerdict,
    ComplianceStatus,
    ExpectedResult,
)
from stage3_compiler import SymbolicNetwork
from config import MAX_HOPS

logger = logging.getLogger(__name__)


class BoundedModelChecker:
    """
    Performs bounded reachability checks against a compiled SymbolicNetwork.
    """

    def __init__(self, network: SymbolicNetwork, max_hops: int = MAX_HOPS):
        self.network = network
        self.max_hops = max_hops

    # ─── Core: Build K-Hop Reachability Constraint ───────────────────────

    def _reachable_constraint(self, src_z3, dst_z3, port_z3, k: int):
        """
        Build a Z3 expression asserting that src can reach dst in ≤ k hops
        on the given port.

        Uses the SymbolicNetwork's has_route and sg_allows functions.
        """
        net = self.network

        if k <= 0:
            # Base case: only reachable if src IS dst
            return src_z3 == dst_z3

        # ── 1-Hop: direct connectivity ──────────────────────────────────
        # A single hop requires BOTH a route AND a firewall allow.
        # For port: check specific port OR wildcard (-1 means ANY).
        one_hop = And(
            net.has_route(src_z3, dst_z3) == True,
            Or(
                net.sg_allows(src_z3, dst_z3, port_z3) == True,
                net.sg_allows(src_z3, dst_z3, IntVal(-1)) == True,
            ),
        )

        if k == 1:
            return one_hop

        # ── K-Hop: transitive reachability via intermediate nodes ───────
        # ∃ mid ∈ Nodes: reachable(src, mid, 1) ∧ reachable(mid, dst, k-1)
        #
        # For finite enumerated types, we expand the existential over all
        # concrete node values rather than using Z3's Exists quantifier.
        # This avoids quantifier instantiation issues with finite sorts.

        mid_clauses = []
        for mid_name, mid_z3 in zip(
            self.network.get_node_names(), self.network.get_all_node_consts()
        ):
            # mid must not be src or dst (to avoid trivial loops)
            clause = And(
                Not(mid_z3 == src_z3),
                Not(mid_z3 == dst_z3),
                self._reachable_constraint(src_z3, mid_z3, port_z3, 1),
                self._reachable_constraint(mid_z3, dst_z3, port_z3, k - 1),
            )
            mid_clauses.append(clause)

        # Reachable in k hops = direct 1-hop OR via some intermediate
        return Or(one_hop, *mid_clauses)

    # ─── Check a Single Audit Rule ───────────────────────────────────────

    def check_rule(self, rule: AuditRule) -> AuditVerdict:
        """
        Test one audit rule against the compiled network.

        Creates a FRESH solver (push/pop on the base solver) and asserts
        the reachability condition. The solver's SAT/UNSAT result is then
        compared against the rule's expected_result.
        """
        logger.info(f"[Stage 4] Checking rule {rule.rule_id}: "
                    f"{rule.source_zone} → {rule.destination_zone} "
                    f"port={rule.target_port}")

        # Resolve Z3 constants
        try:
            src_z3 = self.network.get_node_const(rule.source_zone)
            dst_z3 = self.network.get_node_const(rule.destination_zone)
        except KeyError as e:
            return AuditVerdict(
                rule_id=rule.rule_id,
                description=rule.description,
                source_zone=rule.source_zone,
                destination_zone=rule.destination_zone,
                target_port=rule.target_port,
                expected_result=rule.expected_result.value,
                actual_result="ERROR",
                compliance=ComplianceStatus.NON_COMPLIANT,
                explanation=f"Zone not found in network facts: {e}",
            )

        # Resolve port
        port_int = rule.port_as_int()
        if port_int is None:
            port_z3 = IntVal(-1)   # ANY → wildcard marker
        else:
            port_z3 = IntVal(port_int)

        # Build reachability constraint up to max_hops
        reachability = self._reachable_constraint(
            src_z3, dst_z3, port_z3, self.max_hops
        )

        # Create a fresh solver with the base network constraints
        check_solver = Solver()
        # Copy all base assertions from the compiled network
        for assertion in self.network.solver.assertions():
            check_solver.add(assertion)

        # Assert: "there EXISTS a path" (reachability is satisfiable)
        check_solver.add(reachability)

        result = check_solver.check()

        # ── Interpret result ────────────────────────────────────────────
        if result == sat:
            actual = "SAT"
        elif result == unsat:
            actual = "UNSAT"
        else:
            actual = "UNKNOWN"

        # Compare against expected
        matches = (actual == rule.expected_result.value)
        compliance = (
            ComplianceStatus.COMPLIANT if matches
            else ComplianceStatus.NON_COMPLIANT
        )

        # Extract attack path if SAT and non-compliant
        attack_path = None
        explanation = ""
        if actual == "SAT" and not matches:
            attack_path = self._extract_attack_path(
                check_solver, src_z3, dst_z3, port_z3
            )
            explanation = (
                f"VIOLATION: A reachability path exists from "
                f"{rule.source_zone} to {rule.destination_zone} "
                f"(port {rule.target_port}) but policy expects isolation. "
                f"Attack path: {' → '.join(attack_path) if attack_path else 'unknown'}"
            )
        elif actual == "UNSAT" and not matches:
            explanation = (
                f"VIOLATION: No reachability path found from "
                f"{rule.source_zone} to {rule.destination_zone} "
                f"(port {rule.target_port}) but policy expects connectivity."
            )
        elif matches:
            explanation = (
                f"PASS: Result '{actual}' matches expected '{rule.expected_result.value}'. "
                f"Control 8.22 requirement satisfied."
            )

        verdict = AuditVerdict(
            rule_id=rule.rule_id,
            description=rule.description,
            source_zone=rule.source_zone,
            destination_zone=rule.destination_zone,
            target_port=rule.target_port,
            expected_result=rule.expected_result.value,
            actual_result=actual,
            compliance=compliance,
            attack_path=attack_path,
            explanation=explanation,
        )

        logger.info(
            f"[Stage 4] Rule {rule.rule_id}: "
            f"expected={rule.expected_result.value}, actual={actual}, "
            f"compliance={compliance.value}"
        )
        return verdict

    # ─── Extract Attack Path from SAT Model ──────────────────────────────

    def _extract_attack_path(
        self, solver: Solver, src_z3, dst_z3, port_z3
    ) -> List[str]:
        """
        When the solver finds SAT (a path exists), reconstruct the
        concrete path by inspecting which intermediate nodes are used.
        """
        model = solver.model()
        path = []
        node_names = self.network.get_node_names()
        node_consts = self.network.get_all_node_consts()
        net = self.network

        # Find the source name
        src_name = None
        for name, const in zip(node_names, node_consts):
            if src_z3.eq(const):
                src_name = name
                break
        if src_name:
            path.append(src_name)

        # Try to reconstruct intermediate hops
        current = src_z3
        visited = {src_name}
        for hop in range(self.max_hops):
            found_next = False
            for name, mid_z3 in zip(node_names, node_consts):
                if name in visited:
                    continue
                # Check if current → mid has route and ACL allow
                has_r = model.eval(
                    net.has_route(current, mid_z3), model_completion=True
                )
                sg_specific = model.eval(
                    net.sg_allows(current, mid_z3, port_z3), model_completion=True
                )
                sg_any = model.eval(
                    net.sg_allows(current, mid_z3, IntVal(-1)), model_completion=True
                )

                if str(has_r) == "True" and (
                    str(sg_specific) == "True" or str(sg_any) == "True"
                ):
                    path.append(name)
                    visited.add(name)
                    current = mid_z3
                    found_next = True

                    # Check if we reached dst
                    for dname, dconst in zip(node_names, node_consts):
                        if dst_z3.eq(dconst) and name == dname:
                            return path
                    break

            if not found_next:
                break

        # Append destination if not already in path
        for name, const in zip(node_names, node_consts):
            if dst_z3.eq(const) and name not in visited:
                path.append(name)
                break

        return path

    # ─── Run Full Audit ──────────────────────────────────────────────────

    def run_audit(self, policy: AuditPolicy) -> AuditReport:
        """
        Execute all audit rules from the policy against the compiled network.

        Returns:
            AuditReport with verdicts for each rule.
        """
        from datetime import datetime, timezone

        report = AuditReport(
            timestamp=datetime.now(timezone.utc).isoformat(),
        )

        for rule in policy.audit_policies:
            verdict = self.check_rule(rule)
            report.verdicts.append(verdict)

        report.compute_overall()

        logger.info(
            f"[Stage 4] Audit complete: {report.overall_compliance.value} "
            f"({sum(1 for v in report.verdicts if v.compliance == ComplianceStatus.COMPLIANT)}"
            f"/{len(report.verdicts)} rules passed)"
        )
        return report
