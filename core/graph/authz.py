"""Privilege ordering, tenancy and authorization-model consistency, from control-plane facts.

Two facts the graph could hold but nothing read: how roles are *ordered* by privilege, and which
tenant an identity belongs to. Both are declared by the operator on the node, at
``control_plane`` trust, and both are read here and nowhere else so there is one definition:

* ``role`` node, ``attributes["privilege_level"]``: an integer, higher being more privileged.
* ``identity``/``user`` node, ``attributes["tenant"]``: the tenant the identity belongs to.

An observation can never supply either. A role node the application merely *appeared* to have,
or a tenant inferred from a response body, yields ``None`` here, and every function below then
declines to characterise the relationship rather than guessing at it. This is the same rule
:class:`core.validation_engine.facts.GraphFacts` applies to ownership and role restriction, and
that class delegates to these functions rather than keeping a second reader.

What this adds to attack-path reasoning
---------------------------------------
``core/graph/paths.py`` already detects cross-identity object access (BOLA) and function-level
escalation (BFLA). Privilege ordering and tenancy do not add new paths -- that would propose a
second hypothesis for the same pair of requests and spend the engagement's budget twice -- they
*characterise* the paths already found:

* a BOLA path between two identities at the same privilege level is **horizontal** escalation;
* one that crosses a declared tenant boundary is a **multi-tenant isolation** failure;
* a BFLA path where the restricted role outranks the actor's own is **vertical** escalation,
  as opposed to a lateral role the actor simply does not hold.

The test executed is the same paired, read-only comparison through the same broker. What
improves is which identity pair is worth choosing and what the finding is called.

:func:`role_permission_inconsistencies` is a capability of its own, and the only one here that
needs no network at all: it reads the declared authorization model and names the places where
that model contradicts itself.
"""
from __future__ import annotations

from core.graph.store import AttackGraph

PRIVILEGE_ATTRIBUTE = "privilege_level"
TENANT_ATTRIBUTE = "tenant"

HORIZONTAL = "horizontal"
VERTICAL = "vertical"
LATERAL = "lateral"

#: The kinds of contradiction :func:`role_permission_inconsistencies` reports.
INCONSISTENCY_KINDS = ("role_without_privilege_level", "role_grants_access_without_permission",
                       "permission_grants_no_function", "function_granted_across_privilege_levels",
                       "identity_holds_roles_of_different_privilege",
                       "same_roles_different_declared_access")

_IDENTITY_TYPES = ("identity", "user")


def _control_plane_node(graph: AttackGraph, node_type: str, key: str):
    node = graph.get_node(node_type, key)
    return node if node is not None and node["trust"] == "control_plane" else None


def _identity_node(graph: AttackGraph, key: str):
    for node_type in _IDENTITY_TYPES:
        node = _control_plane_node(graph, node_type, key)
        if node is not None:
            return node
    return None


def role_privilege_level(graph: AttackGraph, role_key: str):
    """The operator-declared privilege level of a role, or ``None`` if it has none."""
    node = _control_plane_node(graph, "role", role_key)
    if node is None:
        return None
    level = (node.get("attributes") or {}).get(PRIVILEGE_ATTRIBUTE)
    if isinstance(level, bool) or not isinstance(level, (int, float)):
        return None
    return int(level)


def identity_roles(graph: AttackGraph, identity_key: str) -> frozenset:
    """The roles declared for an identity, at control-plane trust on both ends."""
    node = _identity_node(graph, identity_key)
    if node is None:
        return frozenset()
    roles = set()
    for edge in graph.edges("HAS_ROLE", src_id=node["node_id"]):
        if edge["trust"] != "control_plane":
            continue
        role = graph.get_node_by_id(edge["dst"])
        if role is not None and role["node_type"] == "role" and role["trust"] == "control_plane":
            roles.add(role["key"])
    return frozenset(roles)


def identity_privilege_level(graph: AttackGraph, identity_key: str):
    """The highest declared level among an identity's roles, or ``None`` if none is declared.

    The maximum, because holding any role grants what that role can do; an identity whose roles
    carry no declared level has no level, rather than a default of zero -- an assumed zero would
    make every comparison look like an escalation.
    """
    levels = [role_privilege_level(graph, role) for role in identity_roles(graph, identity_key)]
    known = [level for level in levels if level is not None]
    return max(known) if known else None


def identity_tenant(graph: AttackGraph, identity_key: str):
    """The operator-declared tenant of an identity, or ``None``."""
    node = _identity_node(graph, identity_key)
    if node is None:
        return None
    tenant = (node.get("attributes") or {}).get(TENANT_ATTRIBUTE)
    text = str(tenant).strip() if tenant is not None else ""
    return text or None


def privilege_relation(graph: AttackGraph, actor_key: str, other_key: str) -> dict:
    """How two identities compare: horizontal, vertical, or not characterisable."""
    actor_level = identity_privilege_level(graph, actor_key)
    other_level = identity_privilege_level(graph, other_key)
    if actor_level is None or other_level is None:
        return {"relation": None, "actor_level": actor_level, "other_level": other_level,
                "reason": "at least one identity has no operator-declared privilege level"}
    if actor_level == other_level:
        relation = HORIZONTAL
    elif actor_level < other_level:
        relation = VERTICAL
    else:
        relation = LATERAL      # the actor already outranks the other side: no escalation in it
    return {"relation": relation, "actor_level": actor_level, "other_level": other_level,
            "reason": None}


def crosses_tenant_boundary(graph: AttackGraph, actor_key: str, other_key: str) -> dict:
    actor_tenant = identity_tenant(graph, actor_key)
    other_tenant = identity_tenant(graph, other_key)
    if actor_tenant is None or other_tenant is None:
        return {"crosses": None, "actor_tenant": actor_tenant, "other_tenant": other_tenant,
                "reason": "at least one identity has no operator-declared tenant"}
    return {"crosses": actor_tenant != other_tenant, "actor_tenant": actor_tenant,
            "other_tenant": other_tenant, "reason": None}


def role_escalation(graph: AttackGraph, actor_key: str, restricted_role: str) -> dict:
    """Does reaching a role-restricted function mean moving *up*, or merely sideways?"""
    actor_level = identity_privilege_level(graph, actor_key)
    role_level = role_privilege_level(graph, restricted_role)
    if actor_level is None or role_level is None:
        return {"relation": None, "actor_level": actor_level, "role_level": role_level,
                "reason": "the actor or the restricted role has no declared privilege level"}
    if role_level > actor_level:
        relation = VERTICAL
    elif role_level == actor_level:
        relation = HORIZONTAL
    else:
        relation = LATERAL
    return {"relation": relation, "actor_level": actor_level, "role_level": role_level,
            "reason": None}


def highest_privilege_role(graph: AttackGraph, role_keys) -> str | None:
    """The most privileged of some roles, for choosing a baseline identity deliberately.

    Roles with no declared level sort last and keep their alphabetical order, so a model with no
    levels behaves exactly as it did before this function existed.
    """
    roles = sorted({str(role) for role in role_keys or ()})
    if not roles:
        return None
    levelled = [(role_privilege_level(graph, role), role) for role in roles]
    known = [(level, role) for level, role in levelled if level is not None]
    if known:
        return max(known, key=lambda item: (item[0], item[1]))[1]
    return roles[0]


def _role_access(graph: AttackGraph) -> dict:
    """role key -> the endpoints the control plane grants it."""
    access: dict = {}
    for edge in graph.edges("CAN_ACCESS"):
        if edge["trust"] != "control_plane":
            continue
        src = graph.get_node_by_id(edge["src"])
        dst = graph.get_node_by_id(edge["dst"])
        if src is None or dst is None or src["node_type"] != "role":
            continue
        access.setdefault(src["key"], set()).add(dst["key"])
    return access


def _role_permissions(graph: AttackGraph) -> dict:
    permissions: dict = {}
    for edge in graph.edges("HAS_PERMISSION"):
        if edge["trust"] != "control_plane":
            continue
        src = graph.get_node_by_id(edge["src"])
        dst = graph.get_node_by_id(edge["dst"])
        if src is None or dst is None or src["node_type"] != "role":
            continue
        permissions.setdefault(src["key"], set()).add(dst["key"])
    return permissions


def _identity_access(graph: AttackGraph, node) -> set:
    return {graph.get_node_by_id(edge["dst"])["key"]
            for edge in graph.edges("CAN_ACCESS", src_id=node["node_id"])
            if edge["trust"] == "control_plane" and graph.get_node_by_id(edge["dst"]) is not None}


def role_permission_inconsistencies(graph: AttackGraph) -> list[dict]:
    """Places where the *declared* authorization model contradicts itself.

    This is analysis of the control plane, not of the application: it needs no request, reaches
    no target, and proves nothing about whether the application enforces the model. What it does
    is tell an operator which parts of the model cannot be tested meaningfully (a role with no
    privilege level cannot be ordered against another) and which parts make a grant pointless (a
    function granted to both an administrator and an anonymous role is not administrator-only).
    """
    findings: list[dict] = []
    access = _role_access(graph)
    permissions = _role_permissions(graph)
    roles = [node for node in graph.nodes("role") if node["trust"] == "control_plane"]

    for role in roles:
        if role_privilege_level(graph, role["key"]) is None:
            findings.append({
                "kind": "role_without_privilege_level", "subject": role["key"],
                "detail": "The role has no declared privilege_level, so no test can say whether "
                          "reaching its functions is an escalation or a lateral move.",
                "severity_hint": "informational"})
        if access.get(role["key"]) and not permissions.get(role["key"]):
            findings.append({
                "kind": "role_grants_access_without_permission", "subject": role["key"],
                "detail": "The role is granted access to functions but holds no declared "
                          "permission, so what it is allowed to do is not written down anywhere.",
                "functions": sorted(access[role["key"]]), "severity_hint": "low"})
        if permissions.get(role["key"]) and not access.get(role["key"]):
            findings.append({
                "kind": "permission_grants_no_function", "subject": role["key"],
                "detail": "The role holds permissions but is granted no function, so the "
                          "permissions cannot be exercised through any known surface.",
                "permissions": sorted(permissions[role["key"]]), "severity_hint": "informational"})

    by_function: dict = {}
    for role_key, functions in access.items():
        for function in functions:
            by_function.setdefault(function, set()).add(role_key)
    for function, role_keys in sorted(by_function.items()):
        levels = {role_privilege_level(graph, role) for role in role_keys}
        known = {level for level in levels if level is not None}
        if len(known) > 1:
            findings.append({
                "kind": "function_granted_across_privilege_levels", "subject": function,
                "detail": "The function is granted to roles at different privilege levels, so "
                          "the higher-privilege grant does not restrict it.",
                "roles": sorted(role_keys), "levels": sorted(known), "severity_hint": "medium"})

    identities = [node for node in graph.nodes("identity") + graph.nodes("user")
                  if node["trust"] == "control_plane"]
    for identity in identities:
        held = identity_roles(graph, identity["key"])
        levels = {role_privilege_level(graph, role) for role in held}
        known = {level for level in levels if level is not None}
        if len(known) > 1:
            findings.append({
                "kind": "identity_holds_roles_of_different_privilege", "subject": identity["key"],
                "detail": "The identity holds roles at different privilege levels; its effective "
                          "level is the highest, which may not be what the model intends.",
                "roles": sorted(held), "levels": sorted(known), "severity_hint": "low"})

    by_roles: dict = {}
    for identity in identities:
        by_roles.setdefault(identity_roles(graph, identity["key"]), []).append(identity)
    for held, group in sorted(by_roles.items(), key=lambda item: sorted(item[0])):
        if not held or len(group) < 2:
            continue
        declared = {identity["key"]: _identity_access(graph, identity) for identity in group}
        distinct = {frozenset(value) for value in declared.values()}
        if len(distinct) > 1:
            findings.append({
                "kind": "same_roles_different_declared_access",
                "subject": ", ".join(sorted(declared)),
                "detail": "Identities holding exactly the same roles are granted different "
                          "functions, so access does not follow from role alone.",
                "roles": sorted(held),
                "access": {key: sorted(value) for key, value in sorted(declared.items())},
                "severity_hint": "medium"})

    findings.sort(key=lambda item: (item["kind"], item["subject"]))
    return findings


def characterise_paths(graph: AttackGraph, paths) -> list[dict]:
    """Annotate attack paths with privilege ordering and tenancy. Adds no path.

    A BOLA path between equals is horizontal escalation; one across tenants is a multi-tenant
    isolation failure; a BFLA path to a higher-privileged role is vertical escalation. The
    annotation is ``None`` wherever the control plane has not declared enough to say, which is
    the whole point of reading it from the control plane.
    """
    annotated = []
    for path in paths:
        path = dict(path)
        actor = (path.get("start") or {}).get("identity")
        if path.get("category") == "cross_identity_object_access":
            owner = (path.get("target") or {}).get("owner")
            privilege = privilege_relation(graph, actor, owner) if actor and owner else {}
            tenancy = crosses_tenant_boundary(graph, actor, owner) if actor and owner else {}
            path["authorization_characterisation"] = {
                "escalation": privilege.get("relation"),
                "crosses_tenant_boundary": tenancy.get("crosses"),
                "actor_privilege_level": privilege.get("actor_level"),
                "other_privilege_level": privilege.get("other_level"),
                "actor_tenant": tenancy.get("actor_tenant"),
                "other_tenant": tenancy.get("other_tenant"),
                "undeclared": [reason for reason in (privilege.get("reason"), tenancy.get("reason"))
                               if reason]}
        elif path.get("category") == "function_level_privilege_escalation":
            role = (path.get("target") or {}).get("restricted_to_role")
            escalation = role_escalation(graph, actor, role) if actor and role else {}
            path["authorization_characterisation"] = {
                "escalation": escalation.get("relation"),
                "actor_privilege_level": escalation.get("actor_level"),
                "role_privilege_level": escalation.get("role_level"),
                "undeclared": [escalation["reason"]] if escalation.get("reason") else []}
        annotated.append(path)
    return annotated
