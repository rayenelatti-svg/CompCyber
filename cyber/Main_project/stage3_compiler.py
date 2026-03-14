"""
═══════════════════════════════════════════════════════════════════════════════
 STAGE 3: Symbolic Compiler (Z3 SMT Integration)
═══════════════════════════════════════════════════════════════════════════════

Purpose:
  Translate the LLM-produced NetworkFacts (JSON) into First-Order Logic
  constraints inside the Z3 SMT solver. This stage builds the logical
  "universe" that Stage 4 will query.

Architecture Notes:
  - Physical vs. Logical Segregation:
    Physical segregation can be verified by appending LLDP (Link Layer
    Discovery Protocol) neighbor data to the has_route facts. If two zones
    share NO physical LLDP adjacency AND no Layer-3 route, Z3 will prove
    UNSAT for any reachability query between them, confirming air-gap
    isolation.

CRITICAL DESIGN DECISIONS:

  1. IMPLICIT DENY (Default-Closed):
     All routes and ACLs default to False via ForAll quantifiers.
     Only explicit LLM-extracted facts flip them to True.
     This mirrors real firewall behavior (implicit deny at end of ACL).

  2. DIRECTIONALITY:
     has_route(A, B) ≠ has_route(B, A)
     sg_allows(A, B, port) ≠ sg_allows(B, A, port)
     Every fact is encoded as a one-way assertion.

  3. THE BLACKHOLE CASE:
     A hop requires BOTH has_route(src, dst) == True AND
     sg_allows(src, dst, port) == True. If only one is present,
     the hop is blocked — correctly modeling firewall-allows-but-no-route
     and route-exists-but-firewall-blocks scenarios.
"""

from __future__ import annotations
import logging
from typing import Dict, List, Tuple

from z3 import (
    BoolSort,
    Const,
    Consts,
    DatatypeSort,
    Datatype,
    ExprRef,
    ForAll,
    Function,
    IntSort,
    IntVal,
    Solver,
    And,
    Or,
    Exists,
    Not,
    sat,
    unsat,
    unknown,
)

from schemas import NetworkFacts

logger = logging.getLogger(__name__)


class SymbolicNetwork:
    """
    Compiles NetworkFacts into a Z3 solver context.

    Attributes:
        solver:       The Z3 Solver instance with all assertions loaded.
        node_sort:    The Z3 Datatype representing network nodes.
        node_consts:  Mapping from node-name (str) → Z3 Const.
        has_route:    Z3 Function(Node, Node) → Bool
        sg_allows:    Z3 Function(Node, Node, Int) → Bool
    """

    def __init__(self, facts: NetworkFacts):
        self.facts = facts
        self.solver = Solver()
        self.node_consts: Dict[str, ExprRef] = {}

        # Build the Z3 universe
        self._declare_node_datatype()
        self._declare_functions()
        self._assert_routes()
        self._assert_acls()

        logger.info(
            f"[Stage 3] Symbolic network compiled: "
            f"{len(facts.nodes)} nodes, "
            f"{len(facts.routes)} route assertions, "
            f"{len(facts.acls)} ACL assertions."
        )

    # ─── Step 1: Node Datatype ───────────────────────────────────────────

    def _declare_node_datatype(self):
        """
        Declare an enumerated Z3 Datatype for network nodes.
        Each node from the LLM facts becomes a distinct constructor.
        """
        node_dt = Datatype("Node")
        for name in self.facts.nodes:
            # Z3 constructor names must be valid identifiers
            safe_name = name.replace("-", "_").replace(".", "_").replace("/", "_")
            node_dt.declare(safe_name)
        self.node_sort: DatatypeSort = node_dt.create()

        # Create a mapping: original name → Z3 const
        for i, name in enumerate(self.facts.nodes):
            self.node_consts[name] = self.node_sort.constructor(i)()

    # ─── Step 2: Uninterpreted Functions ─────────────────────────────────

    def _declare_functions(self):
        """
        Declare the two core relations:
          has_route(src, dst)        → Bool
          sg_allows(src, dst, port)  → Bool
        """
        self.has_route = Function(
            "has_route", self.node_sort, self.node_sort, BoolSort()
        )
        self.sg_allows = Function(
            "sg_allows", self.node_sort, self.node_sort, IntSort(), BoolSort()
        )

    # ─── Step 3: Implicit Deny (Default False) ──────────────────────────

    def _assert_routes(self):
        """
        Assert route presence for exact pairs, false for rest.
        """
        route_pairs = {(r.src, r.dst) for r in self.facts.routes}
        
        for src_name, src_z3 in self.node_consts.items():
            for dst_name, dst_z3 in self.node_consts.items():
                if (src_name, dst_name) in route_pairs:
                    self.solver.add(self.has_route(src_z3, dst_z3) == True)
                else:
                    self.solver.add(self.has_route(src_z3, dst_z3) == False)

    def _assert_acls(self):
        """
        Assert firewall rules.
        """
        from z3 import Or, ForAll, Int
        p = Int('p')
        
        # Group allows by (src, dst)
        allows = {}
        for src in self.facts.nodes:
            for dst in self.facts.nodes:
                allows[(src, dst)] = []
                
        for acl in self.facts.acls:
            if acl.action.lower() == "allow":
                allows[(acl.src, acl.dst)].append(acl.port_as_int())
                
        for (src_name, dst_name), ports in allows.items():
            src_z3 = self.node_consts.get(src_name)
            dst_z3 = self.node_consts.get(dst_name)
            if src_z3 is None or dst_z3 is None:
                continue
                
            if not ports:
                # No allows -> always false
                self.solver.add(ForAll([p], self.sg_allows(src_z3, dst_z3, p) == False))
            else:
                # Build OR clause
                conditions = []
                for port in ports:
                    if port is None:
                        conditions.append(True) # ANY port marker, meaning everything is allowed
                    else:
                        conditions.append(p == port)
                        conditions.append(p == -1) # Also explicitly allow wildcard query (-1) to match
                
                # If ANY is in ports, True will be in conditions, so it's globally True.
                if True in conditions:
                    self.solver.add(ForAll([p], self.sg_allows(src_z3, dst_z3, p) == True))
                else:
                    self.solver.add(ForAll([p], self.sg_allows(src_z3, dst_z3, p) == Or(*conditions)))

    # ─── Public API ──────────────────────────────────────────────────────

    def get_node_const(self, name: str) -> ExprRef:
        """Look up the Z3 constant for a node by name."""
        if name not in self.node_consts:
            raise KeyError(
                f"Node '{name}' not found in compiled network. "
                f"Available: {list(self.node_consts.keys())}"
            )
        return self.node_consts[name]

    def get_all_node_consts(self) -> List[ExprRef]:
        """Return all Z3 node constants."""
        return list(self.node_consts.values())

    def get_node_names(self) -> List[str]:
        """Return all node names."""
        return list(self.node_consts.keys())
