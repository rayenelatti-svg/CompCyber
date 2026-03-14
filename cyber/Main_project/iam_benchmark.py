from __future__ import annotations

import random
import time
import tracemalloc
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Dict, List, Tuple

import networkx as nx
import numpy as np
from z3 import (
    And,
    BoolSort,
    BoolVal,
    EnumSort,
    Exists,
    Function,
    Not,
    Or,
    Solver,
    sat,
)


ExtractedData = Dict[str, List]
ToxicCombinations = Dict[str, List[str]]


def _normalize(data: ExtractedData):
    users = list(data["users"])
    roles = list(data["roles"])
    permissions = list(data["permissions"])

    assignments = list(data.get("assignments", []))
    role_allows = list(data.get("role_allows", []))
    role_denys = list(data.get("role_denys", []))
    user_allows = list(data.get("user_allows", []))
    user_denys = list(data.get("user_denys", []))

    return (
        users,
        roles,
        permissions,
        assignments,
        role_allows,
        role_denys,
        user_allows,
        user_denys,
    )


def audit_bitmask(data: ExtractedData, toxic_combos: ToxicCombinations) -> Dict[str, List[str]]:
    users, roles, permissions, assignments, role_allows, role_denys, user_allows, user_denys = _normalize(data)

    perm_index = {perm: idx for idx, perm in enumerate(permissions)}
    role_allow_mask = {role: 0 for role in roles}
    role_deny_mask = {role: 0 for role in roles}
    user_allow_mask = {user: 0 for user in users}
    user_deny_mask = {user: 0 for user in users}
    user_roles = defaultdict(list)

    for user, role in assignments:
        if user in user_allow_mask and role in role_allow_mask:
            user_roles[user].append(role)

    for role, perm in role_allows:
        if role in role_allow_mask and perm in perm_index:
            role_allow_mask[role] |= 1 << perm_index[perm]

    for role, perm in role_denys:
        if role in role_deny_mask and perm in perm_index:
            role_deny_mask[role] |= 1 << perm_index[perm]

    for user, perm in user_allows:
        if user in user_allow_mask and perm in perm_index:
            user_allow_mask[user] |= 1 << perm_index[perm]

    for user, perm in user_denys:
        if user in user_deny_mask and perm in perm_index:
            user_deny_mask[user] |= 1 << perm_index[perm]

    effective_mask_by_user = {}
    for user in users:
        inherited_allow = 0
        inherited_deny = 0
        for role in user_roles[user]:
            inherited_allow |= role_allow_mask[role]
            inherited_deny |= role_deny_mask[role]
        allow_mask = inherited_allow | user_allow_mask[user]
        deny_mask = inherited_deny | user_deny_mask[user]
        effective_mask_by_user[user] = allow_mask & ~deny_mask

    toxic_masks = {}
    for combo_name, perms in toxic_combos.items():
        mask = 0
        for perm in perms:
            if perm in perm_index:
                mask |= 1 << perm_index[perm]
        toxic_masks[combo_name] = mask

    results: Dict[str, List[str]] = {name: [] for name in toxic_combos}
    for combo_name, toxic_mask in toxic_masks.items():
        if toxic_mask == 0:
            continue
        for user in users:
            if (effective_mask_by_user[user] & toxic_mask) == toxic_mask:
                results[combo_name].append(user)
    return results


def audit_matrix(data: ExtractedData, toxic_combos: ToxicCombinations) -> Dict[str, List[str]]:
    users, roles, permissions, assignments, role_allows, role_denys, user_allows, user_denys = _normalize(data)

    user_index = {user: idx for idx, user in enumerate(users)}
    role_index = {role: idx for idx, role in enumerate(roles)}
    perm_index = {perm: idx for idx, perm in enumerate(permissions)}

    ur = np.zeros((len(users), len(roles)), dtype=bool)
    ra = np.zeros((len(roles), len(permissions)), dtype=bool)
    rd = np.zeros((len(roles), len(permissions)), dtype=bool)
    ua = np.zeros((len(users), len(permissions)), dtype=bool)
    ud = np.zeros((len(users), len(permissions)), dtype=bool)

    for user, role in assignments:
        if user in user_index and role in role_index:
            ur[user_index[user], role_index[role]] = True

    for role, perm in role_allows:
        if role in role_index and perm in perm_index:
            ra[role_index[role], perm_index[perm]] = True

    for role, perm in role_denys:
        if role in role_index and perm in perm_index:
            rd[role_index[role], perm_index[perm]] = True

    for user, perm in user_allows:
        if user in user_index and perm in perm_index:
            ua[user_index[user], perm_index[perm]] = True

    for user, perm in user_denys:
        if user in user_index and perm in perm_index:
            ud[user_index[user], perm_index[perm]] = True

    inherited_allow = (ur.astype(np.int8) @ ra.astype(np.int8)) > 0
    inherited_deny = (ur.astype(np.int8) @ rd.astype(np.int8)) > 0

    effective = (ua | inherited_allow) & ~(ud | inherited_deny)

    results: Dict[str, List[str]] = {name: [] for name in toxic_combos}
    for combo_name, perms in toxic_combos.items():
        idxs = [perm_index[p] for p in perms if p in perm_index]
        if not idxs:
            continue
        toxic_slice = effective[:, idxs]
        violating_rows = np.all(toxic_slice, axis=1)
        results[combo_name] = [users[i] for i, violated in enumerate(violating_rows) if violated]
    return results


def audit_graph(data: ExtractedData, toxic_combos: ToxicCombinations) -> Dict[str, List[str]]:
    users, roles, permissions, assignments, role_allows, role_denys, user_allows, user_denys = _normalize(data)

    g = nx.DiGraph()

    for user in users:
        g.add_node(("user", user))
    for role in roles:
        g.add_node(("role", role))
    for perm in permissions:
        g.add_node(("perm", perm))

    for user, role in assignments:
        if user in users and role in roles:
            g.add_edge(("user", user), ("role", role), edge_type="assignment")

    for role, perm in role_allows:
        if role in roles and perm in permissions:
            g.add_edge(("role", role), ("perm", perm), edge_type="allow")

    for role, perm in role_denys:
        if role in roles and perm in permissions:
            g.add_edge(("role", role), ("perm", perm), edge_type="deny")

    for user, perm in user_allows:
        if user in users and perm in permissions:
            g.add_edge(("user", user), ("perm", perm), edge_type="allow")

    for user, perm in user_denys:
        if user in users and perm in permissions:
            g.add_edge(("user", user), ("perm", perm), edge_type="deny")

    def bfs_effective_permissions(user_name: str) -> set[str]:
        start = ("user", user_name)
        queue = deque([start])
        visited = {start}
        allowed_perms: set[str] = set()
        denied_perms: set[str] = set()

        while queue:
            node = queue.popleft()
            for _, dst, edge_data in g.out_edges(node, data=True):
                edge_type = edge_data.get("edge_type")
                dst_kind, dst_name = dst

                if edge_type == "deny" and dst_kind == "perm":
                    denied_perms.add(dst_name)
                    if dst_name in allowed_perms:
                        allowed_perms.remove(dst_name)
                    continue

                if edge_type == "allow" and dst_kind == "perm":
                    if dst_name not in denied_perms:
                        allowed_perms.add(dst_name)
                    continue

                if edge_type == "assignment" and dst not in visited:
                    visited.add(dst)
                    queue.append(dst)

        return allowed_perms

    user_effective = {user: bfs_effective_permissions(user) for user in users}

    results: Dict[str, List[str]] = {name: [] for name in toxic_combos}
    for combo_name, perms in toxic_combos.items():
        required = set(perms)
        for user in users:
            if required.issubset(user_effective[user]):
                results[combo_name].append(user)
    return results


def audit_z3(data: ExtractedData, toxic_combos: ToxicCombinations) -> Dict[str, List[str]]:
    users, roles, permissions, assignments, role_allows, role_denys, user_allows, user_denys = _normalize(data)

    UserSort, user_consts = EnumSort("User", users)
    RoleSort, role_consts = EnumSort("Role", roles)
    PermSort, perm_consts = EnumSort("Perm", permissions)

    user_of = {name: const for name, const in zip(users, user_consts)}
    role_of = {name: const for name, const in zip(roles, role_consts)}
    perm_of = {name: const for name, const in zip(permissions, perm_consts)}

    Assigned = Function("Assigned", UserSort, RoleSort, BoolSort())
    RoleAllow = Function("RoleAllow", RoleSort, PermSort, BoolSort())
    RoleDeny = Function("RoleDeny", RoleSort, PermSort, BoolSort())
    UserAllow = Function("UserAllow", UserSort, PermSort, BoolSort())
    UserDeny = Function("UserDeny", UserSort, PermSort, BoolSort())
    Effective = Function("Effective", UserSort, PermSort, BoolSort())

    solver = Solver()

    assignment_set = {
        (user, role)
        for user, role in assignments
        if user in user_of and role in role_of
    }
    role_allow_set = {
        (role, perm)
        for role, perm in role_allows
        if role in role_of and perm in perm_of
    }
    role_deny_set = {
        (role, perm)
        for role, perm in role_denys
        if role in role_of and perm in perm_of
    }
    user_allow_set = {
        (user, perm)
        for user, perm in user_allows
        if user in user_of and perm in perm_of
    }
    user_deny_set = {
        (user, perm)
        for user, perm in user_denys
        if user in user_of and perm in perm_of
    }

    for u_name in users:
        u_const = user_of[u_name]
        for r_name in roles:
            r_const = role_of[r_name]
            solver.add(Assigned(u_const, r_const) == BoolVal((u_name, r_name) in assignment_set))

    for r_name in roles:
        r_const = role_of[r_name]
        for p_name in permissions:
            p_const = perm_of[p_name]
            solver.add(RoleAllow(r_const, p_const) == BoolVal((r_name, p_name) in role_allow_set))
            solver.add(RoleDeny(r_const, p_const) == BoolVal((r_name, p_name) in role_deny_set))

    for u_name in users:
        u_const = user_of[u_name]
        for p_name in permissions:
            p_const = perm_of[p_name]
            solver.add(UserAllow(u_const, p_const) == BoolVal((u_name, p_name) in user_allow_set))
            solver.add(UserDeny(u_const, p_const) == BoolVal((u_name, p_name) in user_deny_set))

    from z3 import Const

    R = Const("R", RoleSort)
    for u_const in user_consts:
        for p_const in perm_consts:
            inherited_allow = Exists([R], And(Assigned(u_const, R), RoleAllow(R, p_const)))
            inherited_deny = Exists([R], And(Assigned(u_const, R), RoleDeny(R, p_const)))
            solver.add(
                Effective(u_const, p_const)
                == And(
                    Or(UserAllow(u_const, p_const), inherited_allow),
                    Not(Or(UserDeny(u_const, p_const), inherited_deny)),
                )
            )

    results: Dict[str, List[str]] = {name: [] for name in toxic_combos}
    for combo_name, perms in toxic_combos.items():
        valid_perms = [perm_of[perm] for perm in perms if perm in perm_of]
        if not valid_perms:
            continue

        for user_name in users:
            solver.push()
            solver.add(And(*[Effective(user_of[user_name], perm_const) for perm_const in valid_perms]))
            if solver.check() == sat:
                results[combo_name].append(user_name)
            solver.pop()

    return results


def generate_enterprise_iam_data(
    num_users: int,
    num_roles: int,
    num_perms: int,
    num_toxic_combos: int,
) -> Tuple[ExtractedData, ToxicCombinations]:
    users = [f"User_{i + 1}" for i in range(num_users)]
    roles = [f"Role_{i + 1}" for i in range(num_roles)]
    permissions = [f"Perm_{i + 1}" for i in range(num_perms)]

    top_k = max(1, int(0.1 * num_roles))
    weights = np.zeros(num_roles, dtype=float)
    weights[:top_k] = 0.8 / top_k
    if num_roles > top_k:
        weights[top_k:] = 0.2 / (num_roles - top_k)

    assignments_set = set()
    for user in users:
        role_count = int(np.random.choice([1, 2, 3], p=[0.7, 0.22, 0.08]))
        chosen_idx = np.random.choice(num_roles, size=min(role_count, num_roles), replace=False, p=weights)
        for idx in chosen_idx:
            assignments_set.add((user, roles[idx]))

    role_allows_set = set()
    min_grants = min(5, num_perms)
    max_grants = min(50, num_perms)
    for role in roles:
        if max_grants == 0:
            continue
        grant_count = random.randint(min_grants, max_grants)
        chosen_perms = random.sample(permissions, grant_count)
        for perm in chosen_perms:
            role_allows_set.add((role, perm))

    role_denys_set = set()
    deny_role_count = max(1, int(0.02 * num_roles)) if num_roles > 0 else 0
    if deny_role_count > 0 and roles:
        deny_roles = random.sample(roles, min(deny_role_count, len(roles)))
        for role in deny_roles:
            deny_count = random.randint(1, min(3, max(1, num_perms)))
            deny_perms = random.sample(permissions, deny_count)
            for perm in deny_perms:
                role_denys_set.add((role, perm))

    user_allows_set = set()
    allow_user_count = max(1, int(0.05 * num_users)) if num_users > 0 else 0
    if allow_user_count > 0 and users and permissions:
        allow_users = random.sample(users, min(allow_user_count, len(users)))
        for user in allow_users:
            allow_count = random.randint(1, min(3, num_perms))
            for perm in random.sample(permissions, allow_count):
                user_allows_set.add((user, perm))

    user_denys_set = set()
    deny_user_count = max(1, int(0.01 * num_users)) if num_users > 0 else 0
    if deny_user_count > 0 and users and permissions:
        deny_users = random.sample(users, min(deny_user_count, len(users)))
        for user in deny_users:
            deny_count = random.randint(1, min(2, num_perms))
            for perm in random.sample(permissions, deny_count):
                user_denys_set.add((user, perm))

    toxic_combinations: ToxicCombinations = {}
    for i in range(num_toxic_combos):
        combo_size = random.choice([2, 3]) if num_perms >= 3 else min(2, num_perms)
        if combo_size == 0:
            toxic_combinations[f"SoD_{i + 1}"] = []
            continue
        toxic_combinations[f"SoD_{i + 1}"] = random.sample(permissions, combo_size)

    assignments_by_user = defaultdict(set)
    for user, role in assignments_set:
        assignments_by_user[user].add(role)

    planted_count = min(max(5, min(num_toxic_combos, num_users)), num_users)
    combo_names = list(toxic_combinations.keys())
    for i in range(planted_count):
        user = users[i]
        combo_name = combo_names[i % len(combo_names)] if combo_names else None
        if combo_name is None:
            break
        combo_perms = toxic_combinations[combo_name]

        for perm in combo_perms:
            user_allows_set.add((user, perm))
            if (user, perm) in user_denys_set:
                user_denys_set.remove((user, perm))

            for role in list(assignments_by_user[user]):
                if (role, perm) in role_denys_set:
                    role_denys_set.remove((role, perm))

    extracted_data: ExtractedData = {
        "users": users,
        "roles": roles,
        "permissions": permissions,
        "assignments": sorted(assignments_set),
        "role_allows": sorted(role_allows_set),
        "role_denys": sorted(role_denys_set),
        "user_allows": sorted(user_allows_set),
        "user_denys": sorted(user_denys_set),
    }
    return extracted_data, toxic_combinations


@dataclass
class EngineTiming:
    setup_time: float
    eval_time: float
    total_time: float
    memory_peak_mb: float
    results: Dict[str, List[str]]


def _measure_engine(fn, data: ExtractedData, toxic: ToxicCombinations) -> EngineTiming:
    tracemalloc.start()
    t0 = time.perf_counter()
    setup_state = fn("setup", data, toxic)
    t1 = time.perf_counter()
    results = fn("eval", setup_state, toxic)
    t2 = time.perf_counter()
    _, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return EngineTiming(
        setup_time=t1 - t0,
        eval_time=t2 - t1,
        total_time=t2 - t0,
        memory_peak_mb=peak / (1024 * 1024),
        results=results,
    )


def _bitmask_engine(mode: str, obj, toxic):
    if mode == "setup":
        data = obj
        users, roles, permissions, assignments, role_allows, role_denys, user_allows, user_denys = _normalize(data)
        perm_index = {perm: idx for idx, perm in enumerate(permissions)}
        role_allow_mask = {role: 0 for role in roles}
        role_deny_mask = {role: 0 for role in roles}
        user_allow_mask = {user: 0 for user in users}
        user_deny_mask = {user: 0 for user in users}
        user_roles = defaultdict(list)

        for user, role in assignments:
            if user in user_allow_mask and role in role_allow_mask:
                user_roles[user].append(role)
        for role, perm in role_allows:
            if role in role_allow_mask and perm in perm_index:
                role_allow_mask[role] |= 1 << perm_index[perm]
        for role, perm in role_denys:
            if role in role_deny_mask and perm in perm_index:
                role_deny_mask[role] |= 1 << perm_index[perm]
        for user, perm in user_allows:
            if user in user_allow_mask and perm in perm_index:
                user_allow_mask[user] |= 1 << perm_index[perm]
        for user, perm in user_denys:
            if user in user_deny_mask and perm in perm_index:
                user_deny_mask[user] |= 1 << perm_index[perm]

        return {
            "users": users,
            "perm_index": perm_index,
            "role_allow_mask": role_allow_mask,
            "role_deny_mask": role_deny_mask,
            "user_allow_mask": user_allow_mask,
            "user_deny_mask": user_deny_mask,
            "user_roles": user_roles,
        }

    state = obj
    users = state["users"]
    results = {name: [] for name in toxic}
    effective_by_user = {}
    for user in users:
        inherited_allow = 0
        inherited_deny = 0
        for role in state["user_roles"][user]:
            inherited_allow |= state["role_allow_mask"][role]
            inherited_deny |= state["role_deny_mask"][role]
        allow_mask = inherited_allow | state["user_allow_mask"][user]
        deny_mask = inherited_deny | state["user_deny_mask"][user]
        effective_by_user[user] = allow_mask & ~deny_mask

    for combo_name, perms in toxic.items():
        toxic_mask = 0
        for perm in perms:
            idx = state["perm_index"].get(perm)
            if idx is not None:
                toxic_mask |= 1 << idx
        if toxic_mask == 0:
            continue
        for user in users:
            if (effective_by_user[user] & toxic_mask) == toxic_mask:
                results[combo_name].append(user)
    return results


def _matrix_engine(mode: str, obj, toxic):
    if mode == "setup":
        data = obj
        users, roles, permissions, assignments, role_allows, role_denys, user_allows, user_denys = _normalize(data)
        user_index = {u: i for i, u in enumerate(users)}
        role_index = {r: i for i, r in enumerate(roles)}
        perm_index = {p: i for i, p in enumerate(permissions)}

        ur = np.zeros((len(users), len(roles)), dtype=bool)
        ra = np.zeros((len(roles), len(permissions)), dtype=bool)
        rd = np.zeros((len(roles), len(permissions)), dtype=bool)
        ua = np.zeros((len(users), len(permissions)), dtype=bool)
        ud = np.zeros((len(users), len(permissions)), dtype=bool)

        for user, role in assignments:
            if user in user_index and role in role_index:
                ur[user_index[user], role_index[role]] = True
        for role, perm in role_allows:
            if role in role_index and perm in perm_index:
                ra[role_index[role], perm_index[perm]] = True
        for role, perm in role_denys:
            if role in role_index and perm in perm_index:
                rd[role_index[role], perm_index[perm]] = True
        for user, perm in user_allows:
            if user in user_index and perm in perm_index:
                ua[user_index[user], perm_index[perm]] = True
        for user, perm in user_denys:
            if user in user_index and perm in perm_index:
                ud[user_index[user], perm_index[perm]] = True

        inherited_allow = (ur.astype(np.int8) @ ra.astype(np.int8)) > 0
        inherited_deny = (ur.astype(np.int8) @ rd.astype(np.int8)) > 0
        effective = (ua | inherited_allow) & ~(ud | inherited_deny)

        return {
            "users": users,
            "perm_index": perm_index,
            "effective": effective,
        }

    state = obj
    results = {name: [] for name in toxic}
    for combo_name, perms in toxic.items():
        idxs = [state["perm_index"][p] for p in perms if p in state["perm_index"]]
        if not idxs:
            continue
        violating_rows = np.all(state["effective"][:, idxs], axis=1)
        results[combo_name] = [state["users"][i] for i, v in enumerate(violating_rows) if v]
    return results


def _graph_engine(mode: str, obj, toxic):
    if mode == "setup":
        data = obj
        users, roles, permissions, assignments, role_allows, role_denys, user_allows, user_denys = _normalize(data)
        g = nx.DiGraph()
        for user in users:
            g.add_node(("user", user))
        for role in roles:
            g.add_node(("role", role))
        for perm in permissions:
            g.add_node(("perm", perm))

        for user, role in assignments:
            if user in users and role in roles:
                g.add_edge(("user", user), ("role", role), edge_type="assignment")
        for role, perm in role_allows:
            if role in roles and perm in permissions:
                g.add_edge(("role", role), ("perm", perm), edge_type="allow")
        for role, perm in role_denys:
            if role in roles and perm in permissions:
                g.add_edge(("role", role), ("perm", perm), edge_type="deny")
        for user, perm in user_allows:
            if user in users and perm in permissions:
                g.add_edge(("user", user), ("perm", perm), edge_type="allow")
        for user, perm in user_denys:
            if user in users and perm in permissions:
                g.add_edge(("user", user), ("perm", perm), edge_type="deny")

        return {"users": users, "graph": g}

    state = obj
    g: nx.DiGraph = state["graph"]
    users: List[str] = state["users"]

    def bfs_effective_permissions(user_name: str) -> set[str]:
        start = ("user", user_name)
        queue = deque([start])
        visited = {start}
        allowed_perms: set[str] = set()
        denied_perms: set[str] = set()

        while queue:
            node = queue.popleft()
            for _, dst, edge_data in g.out_edges(node, data=True):
                edge_type = edge_data.get("edge_type")
                dst_kind, dst_name = dst
                if edge_type == "deny" and dst_kind == "perm":
                    denied_perms.add(dst_name)
                    allowed_perms.discard(dst_name)
                    continue
                if edge_type == "allow" and dst_kind == "perm":
                    if dst_name not in denied_perms:
                        allowed_perms.add(dst_name)
                    continue
                if edge_type == "assignment" and dst not in visited:
                    visited.add(dst)
                    queue.append(dst)

        return allowed_perms

    user_effective = {user: bfs_effective_permissions(user) for user in users}
    results = {name: [] for name in toxic}
    for combo_name, perms in toxic.items():
        need = set(perms)
        for user in users:
            if need.issubset(user_effective[user]):
                results[combo_name].append(user)
    return results


def _z3_engine(mode: str, obj, toxic):
    if mode == "setup":
        data = obj
        users, roles, permissions, assignments, role_allows, role_denys, user_allows, user_denys = _normalize(data)

        UserSort, user_consts = EnumSort("BmUser", users)
        RoleSort, role_consts = EnumSort("BmRole", roles)
        PermSort, perm_consts = EnumSort("BmPerm", permissions)

        user_of = {name: const for name, const in zip(users, user_consts)}
        role_of = {name: const for name, const in zip(roles, role_consts)}
        perm_of = {name: const for name, const in zip(permissions, perm_consts)}

        Assigned = Function("BmAssigned", UserSort, RoleSort, BoolSort())
        RoleAllow = Function("BmRoleAllow", RoleSort, PermSort, BoolSort())
        RoleDeny = Function("BmRoleDeny", RoleSort, PermSort, BoolSort())
        UserAllow = Function("BmUserAllow", UserSort, PermSort, BoolSort())
        UserDeny = Function("BmUserDeny", UserSort, PermSort, BoolSort())
        Effective = Function("BmEffective", UserSort, PermSort, BoolSort())

        solver = Solver()

        assignment_set = {
            (user, role)
            for user, role in assignments
            if user in user_of and role in role_of
        }
        role_allow_set = {
            (role, perm)
            for role, perm in role_allows
            if role in role_of and perm in perm_of
        }
        role_deny_set = {
            (role, perm)
            for role, perm in role_denys
            if role in role_of and perm in perm_of
        }
        user_allow_set = {
            (user, perm)
            for user, perm in user_allows
            if user in user_of and perm in perm_of
        }
        user_deny_set = {
            (user, perm)
            for user, perm in user_denys
            if user in user_of and perm in perm_of
        }

        for u_name in users:
            u_const = user_of[u_name]
            for r_name in roles:
                r_const = role_of[r_name]
                solver.add(Assigned(u_const, r_const) == BoolVal((u_name, r_name) in assignment_set))

        for r_name in roles:
            r_const = role_of[r_name]
            for p_name in permissions:
                p_const = perm_of[p_name]
                solver.add(RoleAllow(r_const, p_const) == BoolVal((r_name, p_name) in role_allow_set))
                solver.add(RoleDeny(r_const, p_const) == BoolVal((r_name, p_name) in role_deny_set))

        for u_name in users:
            u_const = user_of[u_name]
            for p_name in permissions:
                p_const = perm_of[p_name]
                solver.add(UserAllow(u_const, p_const) == BoolVal((u_name, p_name) in user_allow_set))
                solver.add(UserDeny(u_const, p_const) == BoolVal((u_name, p_name) in user_deny_set))

        from z3 import Const

        R = Const("BmR", RoleSort)
        for u_const in user_consts:
            for p_const in perm_consts:
                inherited_allow = Exists([R], And(Assigned(u_const, R), RoleAllow(R, p_const)))
                inherited_deny = Exists([R], And(Assigned(u_const, R), RoleDeny(R, p_const)))
                solver.add(
                    Effective(u_const, p_const)
                    == And(
                        Or(UserAllow(u_const, p_const), inherited_allow),
                        Not(Or(UserDeny(u_const, p_const), inherited_deny)),
                    )
                )

        return {
            "solver": solver,
            "users": users,
            "user_of": user_of,
            "perm_of": perm_of,
            "Effective": Effective,
        }

    state = obj
    solver: Solver = state["solver"]
    Effective = state["Effective"]
    user_of = state["user_of"]
    perm_of = state["perm_of"]

    results = {name: [] for name in toxic}
    for combo_name, perms in toxic.items():
        valid_perms = [perm_of[p] for p in perms if p in perm_of]
        if not valid_perms:
            continue
        for user in state["users"]:
            solver.push()
            solver.add(And(*[Effective(user_of[user], p) for p in valid_perms]))
            if solver.check() == sat:
                results[combo_name].append(user)
            solver.pop()
    return results


def benchmark_once(
    num_users: int,
    num_roles: int,
    num_perms: int,
    num_toxic_combos: int,
) -> Dict[str, EngineTiming]:
    data, toxic = generate_enterprise_iam_data(
        num_users=num_users,
        num_roles=num_roles,
        num_perms=num_perms,
        num_toxic_combos=num_toxic_combos,
    )

    bitmask_timing = _measure_engine(_bitmask_engine, data, toxic)
    matrix_timing = _measure_engine(_matrix_engine, data, toxic)
    graph_timing = _measure_engine(_graph_engine, data, toxic)
    z3_timing = _measure_engine(_z3_engine, data, toxic)

    assert (
        bitmask_timing.results
        == matrix_timing.results
        == graph_timing.results
        == z3_timing.results
    ), "Correctness mismatch across engines"

    return {
        "bitmask": bitmask_timing,
        "matrix": matrix_timing,
        "graph": graph_timing,
        "z3": z3_timing,
    }


def print_benchmark_table(num_users: int, num_roles: int, num_perms: int, num_toxic_combos: int) -> None:
    timings = benchmark_once(num_users, num_roles, num_perms, num_toxic_combos)
    violations = sum(len(v) for v in timings["bitmask"].results.values())

    print("=" * 61)
    print(f"BENCHMARK: {num_users:,} Users | {num_roles:,} Roles | {num_perms:,} Permissions")
    print("=" * 61)
    print(f"[PASS] Correctness Check: All engines found {violations} SoD violations.")
    print()
    print("Engine          | Setup Time | Eval Time  | Total Time | Memory Peak")
    print("-" * 68)

    def row(name: str, t: EngineTiming):
        print(
            f"{name:<15} | {t.setup_time:>8.2f} sec | {t.eval_time:>8.2f} sec | "
            f"{t.total_time:>8.2f} sec | {t.memory_peak_mb:>7.0f} MB"
        )

    row("Bitmask", timings["bitmask"])
    row("Matrix (NumPy)", timings["matrix"])
    row("Graph (NetworkX)", timings["graph"])
    row("Z3 SMT Solver", timings["z3"])
    print("=" * 61)


def run_scalability_suite(scales: List[Tuple[int, int, int, int]]) -> None:
    for num_users, num_roles, num_perms, num_toxic_combos in scales:
        try:
            print_benchmark_table(num_users, num_roles, num_perms, num_toxic_combos)
        except MemoryError:
            print(
                f"[FAIL] OOM at {num_users:,} users / {num_roles:,} roles / {num_perms:,} perms"
            )
        except AssertionError as exc:
            print(f"[FAIL] Correctness failure at scale {num_users:,}: {exc}")


if __name__ == "__main__":
    print("Generating 10,000 User Environment...")
    print_benchmark_table(
        num_users=10_000,
        num_roles=500,
        num_perms=2_000,
        num_toxic_combos=10,
    )