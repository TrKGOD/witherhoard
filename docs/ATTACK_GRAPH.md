# Attack / Knowledge Graph

**Phase 2 — foundation.** Status: `lab_verified`. A structured, engagement-scoped
representation of an application's security-relevant entities and relationships that
improves test selection, coverage and validation. It is **not** a visualization layer.

## Why relational, not a graph database

Per the roadmap's engineering rules, a new dependency must earn its place. The graph is
persisted as two typed tables over the **existing SQLite store** (`graph_nodes`,
`graph_edges`, migration `009_attack_graph.sql`). The access patterns we need —
neighbors of a node, edges of a type, path enumeration over a small per-engagement graph —
are served well by indexed edge rows. No graph database is introduced.

## Data model

- **Nodes** (`graph_nodes`): `node_type`, natural `node_key`, `label`, `attributes_json`,
  `trust`, `provenance_json`, `confidence`. Deterministic `node_id = sha256(engagement ∥
  type ∥ key)`, unique per `(engagement, type, key)`.
- **Edges** (`graph_edges`): typed `src → dst` with `trust`, `provenance_json`,
  `evidence_refs_json`, `confidence`; unique per `(engagement, src, type, dst)`.
- **Node types**: engagement, application, host, service, endpoint, route, parameter,
  input, object, object_identifier, identity, user, role, permission, session,
  auth_mechanism, workflow, technology, hypothesis, finding, evidence, trust_boundary.
- **Edge types** (with source/destination constraints in `core/graph/schema.py`): HAS_ROLE,
  HAS_PERMISSION, CAN_ACCESS, OBSERVED_ACCESS, ACCEPTS, RETURNS, REFERENCES, INVOKES,
  DEPENDS_ON, USES, BELONGS_TO, CROSSES, HOSTS, AUTHENTICATES_WITH, TARGETS, SUPPORTS,
  VALIDATED_BY.

## Trust boundary (the security-critical rule)

Every node and edge carries a trust level — `control_plane` > `observed` > `inferred` —
and the strongest assertion wins on upsert. The **authorization/policy edges**
(`HAS_ROLE`, `HAS_PERMISSION`, `CAN_ACCESS`, `BELONGS_TO`) may be asserted **only** from the
control plane. This is enforced in two independent places:

1. **Store** (`store.upsert_edge` → `schema.ensure_authorization_trust`): refuses an
   authorization edge below control-plane trust, regardless of caller.
2. **Ingestion** (`ingest.GraphIngestor.propose`): untrusted agent/target-derived proposals
   cannot assert authorization/observation edges and cannot create principal nodes
   (identity/user/role/permission/trust_boundary).

So an *observation* that identity A reached endpoint E is recorded as `OBSERVED_ACCESS`
(evidence), never as `CAN_ACCESS` (an authorization grant). Untrusted content can never
mutate authorization relationships or invent identities — directly satisfying the roadmap
invariant.

The rule is about the **edge**. A node's own trust is separate, so a control-plane `HAS_ROLE`
out of an `observed` identity node is a legal graph state: use `validation_engine.facts.GraphFacts.
identity_roles`, never a raw `HAS_ROLE` walk, to ask which roles an identity holds — it requires
the identity node at control-plane trust as well, and every consumer must give the same answer.

## Ingestion (`core/graph/ingest.py`)

- **Control plane** (operator facts): `register_identity`, `register_role`,
  `grant_role`, `grant_permission`, `authorize_access`, `authorize_role_access`,
  `declare_object_owner`, `register_endpoint`.
- **Observations** (trusted pipeline): `observe_access` (requires a registered identity),
  and `ingest_browser_report`, which folds a Phase 1 Browser Intelligence report into
  observed endpoint/parameter/route/workflow nodes plus `OBSERVED_ACCESS` for the
  operator-supplied identity. This is the Phase 1 → Phase 2 bridge.
- **Proposals** (untrusted): `propose` persists agent hypotheses as `inferred`, refusing
  authorization edges and principal nodes.

## Attack-path reasoning (`core/graph/paths.py`)

Detectors emit **hypotheses for the planner**, never confirmed findings, and only over
entities already in the graph (no scope/identity broadening):

- `detect_cross_identity_object_access` (BOLA/IDOR): identity A reaches an endpoint that
  `REFERENCES`/`RETURNS` an object that `BELONGS_TO` identity B ≠ A.
- `detect_function_level_escalation` (BFLA): an identity was `OBSERVED_ACCESS` on an
  endpoint whose `CAN_ACCESS` is restricted to a role the identity does not hold.

Each proposed path carries start, target, intermediate nodes, relationship explanations,
supporting evidence, **missing evidence**, required authorization (the authorized
identities involved), a concrete proposed test, the expected observation, and a risk
classification. `find_paths` provides generic acyclic traversal.

## Privilege ordering and tenancy (`core/graph/authz.py`)

Two attributes, both **control-plane only**, let the graph say *what kind* of authorization
failure a path would be:

* `privilege_level` on a `role` node (`GraphIngestor.register_role(..., privilege_level=10)`);
* `tenant` on an `identity` or `user` node (`register_identity(..., tenant="acme")`).

A level or tenant on an `observed` or `inferred` node is **ignored**, exactly as the
authorization trust boundary ignores an observed permission edge: application behaviour cannot
place an identity in a tenant or grant it privilege. An undeclared level reads as `None`, not
zero — an assumed zero would make every comparison look like an escalation — so a pair with
nothing declared is reported as *uncharacterised*, with the reason, rather than as horizontal.

`privilege_relation`, `role_escalation` and `crosses_tenant_boundary` return `horizontal`,
`vertical`, `lateral` or `None`; `identity_privilege_level` takes the maximum of an identity's
declared roles; `highest_privilege_role` picks the baseline identity for a BFLA comparison.
`role_permission_inconsistencies` names six contradictions in the declared model (a role with
no level, a grant with no permission behind it, a permission reaching no function, a function
granted across levels, an identity holding roles of different privilege, identical roles with
different declared access) and touches no network.

`characterise_paths` annotates the paths `propose_attack_paths` already found. It **adds no
path**: horizontal escalation, vertical escalation and a cross-tenant access are the same paired
read-only comparison a BOLA or BFLA path already proposes, so a separate detector would propose
a second hypothesis for one pair of requests and spend the engagement's request budget twice.
What characterisation changes is the identity pair chosen, the finding's name, and the risk —
a vertical escalation or a declared tenant crossing raises a hypothesis to `critical`.

## Query interface (`core/graph/query.py`)

`GraphQuery` exposes the planner-facing reads: `endpoints_for_object`,
`endpoints_for_identity`, `objects_referenced_by_multiple_endpoints`,
`workflows_using_endpoint`, `hypotheses_without_validation`, `low_coverage_endpoints`,
and `identity_access_differences`.

## Tests

`tests/test_attack_graph.py` (20 tests): migration/table creation, node/edge persistence
and dedup, provenance merge, trust upgrade, cross-engagement isolation, invalid-type and
invalid-endpoint rejection, the authorization trust boundary (store-level refusal +
untrusted-proposal refusal + identity-invention refusal), traversal, BOLA and BFLA path
generation (and a true-negative when the actor owns the object), evidence association, the
query methods, identity comparison, and Browser-report ingestion.

## Maturity and follow-ups

`lab_verified` against synthetic in-memory engagements, except `core/graph/authz.py`, which is
`implemented_unverified` (`tests/test_auth_authz_expansion.py`): the privilege, tenancy and
consistency functions and the path characterisation have not been driven by a lab engagement,
and the characterisation itself is not measured by any benchmark route.

Follow-ups: persist findings/evidence lifecycle edges from the validation engine (Phase 4);
wire the planner (Phase 3) to consume `GraphQuery` + `propose_attack_paths`; add more path
detectors (SSRF reachability, trust-boundary crossing) as those test families mature. The
coverage ledger projects the graph's surface into testable cells — see
[COVERAGE_INTELLIGENCE.md](COVERAGE_INTELLIGENCE.md).
