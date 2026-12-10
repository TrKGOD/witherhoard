"""The coverage ledger: declaring testable cells and recording what actually happened to them.

The ledger is a *projection*, not a new source of truth. Surface cells come from the Attack
Graph, class cells come from the planner's own candidate generation, and outcomes come from
executions and validation records. Nothing here decides what to test or whether a target is
authorized; it records what was declared, what ran, and what the result was, at the grain the
planner already works at.

Three invariants hold whatever the caller does:

* A cell reaches ``SUPPORTED``/``REFUTED``/``TESTED`` only when a test really ran.
  :meth:`record_outcome` refuses the call outright (API misuse); the hypothesis-sync path
  downgrades to ``INCONCLUSIVE`` and records why, because an executor's own claim that it
  concluded something is not proof that it reached the target.
* ``executed`` is a ratchet, in this code and in the database (migration 020).
* Every state change appends a ``coverage_events`` row, so any coverage figure can be
  explained afterwards: who moved the cell, from what, to what, and on the strength of which
  execution or validation record.
"""
from __future__ import annotations

import json

from core.coverage.model import (ATTACK_SURFACE, BLOCKED, BUSINESS_LOGIC, CONCLUSIVE_STATES,
                                 IDENTITY, INCONCLUSIVE, NEEDS_OPERATOR, NOT_TESTED, PLANNED,
                                 RUNNING, TESTED, VULNERABILITY_CLASS, CoverageError, advances,
                                 class_for_category, disposition_to_state, is_gap,
                                 requires_execution, validate_state, validate_subject)
from core.redaction import redact
from core.store import immediate_transaction, new_id, utc_now

#: States that describe the present situation rather than progress, and may therefore replace a
#: non-conclusive state even though they do not advance it: a test that can no longer run, or one
#: being re-attempted, is current information about the cell.
_SITUATIONAL = frozenset({RUNNING, BLOCKED, NEEDS_OPERATOR})

_STATE_CHANGING_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

#: Planner hypothesis status -> coverage state.
_HYPOTHESIS_STATES = {
    "PROPOSED": PLANNED, "READY": PLANNED, "DEFERRED": PLANNED, "RUNNING": RUNNING,
    "SUPPORTED": "SUPPORTED", "REFUTED": "REFUTED", "INCONCLUSIVE": INCONCLUSIVE,
    "BLOCKED": BLOCKED,
}

_OPERATOR_HINTS = ("operator", "approval", "approve", "authorization", "credential", "identity")


class CoverageLedger:
    def __init__(self, connection, engagement_id: str, *, graph=None, audit=None):
        self.connection = connection
        self.engagement_id = engagement_id
        self.graph = graph
        self.audit = audit or (lambda event, details: None)

    # -- internals -----------------------------------------------------------------------
    def _immediate(self):
        return immediate_transaction(self.connection)

    def _row(self, item_id: str):
        row = self.connection.execute(
            "SELECT * FROM coverage_items WHERE item_id=? AND engagement_id=?",
            (item_id, self.engagement_id)).fetchone()
        if row is None:
            raise CoverageError("Unknown coverage item: " + str(item_id))
        return row

    def _known_evidence(self, refs) -> list:
        """Evidence references that really belong to this engagement, in the order given."""
        kept = []
        for ref in dict.fromkeys(refs or []):
            if not isinstance(ref, str) or not ref.strip():
                continue
            found = self.connection.execute(
                "SELECT 1 FROM evidence WHERE evidence_id=? AND engagement_id=?",
                (ref, self.engagement_id)).fetchone()
            if found is not None:
                kept.append(ref)
        return kept

    def _owns(self, table: str, column: str, value) -> bool:
        if not value:
            return False
        row = self.connection.execute(
            f"SELECT 1 FROM {table} WHERE {column}=? AND engagement_id=?",
            (value, self.engagement_id)).fetchone()
        return row is not None

    def _execution(self, reference):
        """A ledger execution id this engagement really owns, or ``None``.

        The planner records a hypothesis whose test took several requests as
        ``"task:<task_id>"`` (`AssessmentPipeline._execution_status` decodes it), and
        :meth:`sync_from_hypotheses` reads a hypothesis's ``last_execution_id`` straight out of
        that column. Stored unchanged it put a value in ``coverage_items.last_execution_id``
        that no reader can resolve in the execution ledger -- which the first lab engagement
        found: every SQL-injection cell on a reflecting endpoint named a task, and the surface
        facets those tests exercised were rolled up naming nothing at all. A task reference is
        resolved to that task's most recent execution here, once, and anything this engagement
        does not own becomes ``None`` rather than a dangling reference.
        """
        text = str(reference or "").strip()
        if not text:
            return None
        if text.startswith("task:"):
            row = self.connection.execute(
                "SELECT execution_id FROM executions WHERE engagement_id=? AND task_id=? "
                "ORDER BY created_at DESC,rowid DESC LIMIT 1",
                (self.engagement_id, text[5:])).fetchone()
            return row["execution_id"] if row else None
        return text if self._owns("executions", "execution_id", text) else None

    def _event(self, item_id, from_state, to_state, *, actor, reason=None, execution_id=None,
               validation_record_id=None, detail=None) -> None:
        self.connection.execute(
            "INSERT INTO coverage_events(item_id,engagement_id,from_state,to_state,actor,reason,"
            "execution_id,validation_record_id,detail_json,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (item_id, self.engagement_id, from_state, to_state, str(actor),
             redact(str(reason))[:300] if reason else None, execution_id, validation_record_id,
             json.dumps(detail or {}, sort_keys=True, default=str), utc_now()))

    # -- declaration ---------------------------------------------------------------------
    def declare(self, dimension: str, subject_type: str, subject_key: str, *,
                subject_label: str | None = None, node_id: str | None = None,
                parent_subject_key: str | None = None, vulnerability_class: str | None = None,
                identity: str | None = None, importance: float = 0.0, attributes=None,
                hypothesis_id: str | None = None, actor: str = "coverage-ledger") -> dict:
        """Declare that a cell is testable. Never changes the state of a cell that exists.

        Re-declaring is how a later discovery pass enriches a cell (a label, the graph node it
        now has, a higher importance) without erasing what was learned about it.
        """
        validate_subject(dimension, subject_type)
        if not isinstance(subject_key, str) or not subject_key.strip():
            raise CoverageError("A coverage cell needs a non-empty subject key")
        vclass = (vulnerability_class or "").strip()
        who = (identity or "").strip()
        attributes = dict(attributes or {})
        with self._immediate():
            existing = self.connection.execute(
                "SELECT * FROM coverage_items WHERE engagement_id=? AND dimension=? AND "
                "subject_type=? AND subject_key=? AND vulnerability_class=? AND identity=?",
                (self.engagement_id, dimension, subject_type, subject_key, vclass, who)).fetchone()
            now = utc_now()
            if existing is not None:
                merged = {**json.loads(existing["attributes_json"]), **attributes}
                self.connection.execute(
                    "UPDATE coverage_items SET subject_label=COALESCE(?,subject_label),"
                    "node_id=COALESCE(?,node_id),parent_subject_key=COALESCE(?,parent_subject_key),"
                    "hypothesis_id=COALESCE(hypothesis_id,?),importance=MAX(importance,?),"
                    "attributes_json=?,updated_at=? WHERE item_id=?",
                    (subject_label, node_id, parent_subject_key, hypothesis_id, float(importance),
                     json.dumps(merged, sort_keys=True, default=str), now, existing["item_id"]))
                return self._as_dict(self._row(existing["item_id"]))
            item_id = new_id("cov")
            self.connection.execute(
                "INSERT INTO coverage_items(item_id,engagement_id,dimension,subject_type,subject_key,"
                "subject_label,node_id,parent_subject_key,vulnerability_class,identity,state,executed,"
                "attempts,hypothesis_id,importance,attributes_json,first_seen_at,updated_at) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,0,0,?,?,?,?,?)",
                (item_id, self.engagement_id, dimension, subject_type, subject_key, subject_label,
                 node_id, parent_subject_key, vclass, who, NOT_TESTED, hypothesis_id,
                 float(importance), json.dumps(attributes, sort_keys=True, default=str), now, now))
            self._event(item_id, None, NOT_TESTED, actor=actor, reason="declared")
            return self._as_dict(self._row(item_id))

    # -- transitions ---------------------------------------------------------------------
    def _apply(self, item_id: str, state: str, *, actor: str, reason=None, executed=None,
               execution_id=None, validation_record_id=None, finding_id=None, evidence_refs=None,
               count_attempt: bool = False, detail=None, supersede: bool = False) -> dict:
        state = validate_state(state)
        execution_id = self._execution(execution_id)
        with self._immediate():
            row = self._row(item_id)
            current = row["state"]
            allowed = advances(current, state) or (state in _SITUATIONAL
                                                   and current not in CONCLUSIVE_STATES)
            if supersede and state in CONCLUSIVE_STATES and validation_record_id:
                # One conclusion replaces another only on the strength of a validation record --
                # which is what a retest after remediation produces. The previous conclusion stays
                # in this cell's event history; nothing is erased.
                allowed = True
            if not allowed and state != current:
                # Not an error: a later pass re-declaring the surface, or a stale sync, must not
                # push a settled cell backwards. The attempt is recorded and the cell stands.
                self._event(item_id, current, current, actor=actor, reason="transition_refused",
                            detail={"proposed_state": state,
                                    "proposed_reason": redact(str(reason))[:200] if reason else None})
                return self._as_dict(self._row(item_id))
            now_executed = 1 if (executed or row["executed"]) else 0
            if requires_execution(state) and not now_executed:
                raise CoverageError(
                    f"Refusing to record {state} without an executed test: a proposed, refused or "
                    "unexecuted test is not coverage")
            refs = (self._known_evidence(evidence_refs)
                    if evidence_refs is not None else json.loads(row["evidence_refs_json"]))
            merged_refs = list(dict.fromkeys(json.loads(row["evidence_refs_json"]) + refs))
            record = validation_record_id if self._owns(
                "validation_records", "record_id", validation_record_id) else None
            finding = finding_id if self._owns("findings", "finding_id", finding_id) else None
            self.connection.execute(
                "UPDATE coverage_items SET state=?,state_reason=?,executed=?,"
                "attempts=attempts+?,last_execution_id=COALESCE(?,last_execution_id),"
                "validation_record_id=COALESCE(?,validation_record_id),"
                "finding_id=COALESCE(?,finding_id),evidence_refs_json=?,updated_at=? WHERE item_id=?",
                (state, redact(str(reason))[:300] if reason else None, now_executed,
                 1 if count_attempt else 0, execution_id, record, finding,
                 json.dumps(merged_refs), utc_now(), item_id))
            self._event(item_id, current, state, actor=actor, reason=reason,
                        execution_id=execution_id, validation_record_id=record,
                        detail={**(detail or {}), "evidence_refs": refs} if refs else detail)
            applied = self._as_dict(self._row(item_id))
        # Only a class cell rolls up, which is also why this cannot recurse: the facets it marks
        # live in the other dimensions. Doing it here rather than at each caller means no path
        # can record an execution while leaving the surface it exercised looking untouched.
        if now_executed and applied["dimension"] == VULNERABILITY_CLASS:
            self.rollup_facets(applied, execution_id=execution_id)
        return applied

    def plan(self, item_id: str, *, hypothesis_id=None, reason=None, actor="planner") -> dict:
        if hypothesis_id:
            with self._immediate():
                self.connection.execute(
                    "UPDATE coverage_items SET hypothesis_id=?,updated_at=? WHERE item_id=? "
                    "AND engagement_id=?", (hypothesis_id, utc_now(), item_id, self.engagement_id))
        return self._apply(item_id, PLANNED, actor=actor, reason=reason)

    def start(self, item_id: str, *, execution_id=None, reason=None, actor="planner") -> dict:
        return self._apply(item_id, RUNNING, actor=actor, reason=reason, execution_id=execution_id,
                           count_attempt=True)

    def block(self, item_id: str, reason: str, *, needs_operator: bool = False,
              actor="deterministic_policy") -> dict:
        return self._apply(item_id, NEEDS_OPERATOR if needs_operator else BLOCKED, actor=actor,
                           reason=reason)

    def record_outcome(self, item_id: str, state: str, *, executed: bool, execution_id=None,
                       validation_record_id=None, finding_id=None, evidence_refs=(),
                       reason=None, actor="validation-engine", supersede: bool = False) -> dict:
        """Record the result of a test. A conclusion without an execution is refused.

        ``supersede`` lets a retest's conclusion replace an earlier one, and only ever with a
        validation record behind it (see :meth:`_apply`).
        """
        return self._apply(item_id, state, actor=actor, reason=reason, executed=bool(executed),
                           execution_id=execution_id, validation_record_id=validation_record_id,
                           finding_id=finding_id, evidence_refs=list(evidence_refs or []),
                           supersede=supersede)

    # -- surface projection ----------------------------------------------------------------
    def _graph(self):
        if self.graph is None:
            raise CoverageError("Declaring surface coverage needs an Attack Graph")
        return self.graph

    def _endpoint_importance(self, graph, node) -> float:
        attrs = node.get("attributes", {}) or {}
        score = 0.4
        if (str(attrs.get("method", "GET")).upper() in _STATE_CHANGING_METHODS
                or attrs.get("state_changing")):
            score += 0.2
        if graph.edges("REFERENCES", src_id=node["node_id"]):
            score += 0.2
        if graph.edges("CROSSES", src_id=node["node_id"]):
            score += 0.1
        return min(score, 1.0)

    def declare_surface(self) -> dict:
        """Project the Attack Graph's surface into coverage cells.

        Every element the graph knows becomes a cell at ``NOT_TESTED``: that is the point.
        Discovering an endpoint is not testing it, and until something runs against it the cell
        is a gap with a name rather than an absence nobody can query.
        """
        graph = self._graph()
        from core.probes import probeable_parameter

        declared = 0
        for node_type, dimension, subject_type, weight in (
                ("host", ATTACK_SURFACE, "host", 0.3),
                ("service", ATTACK_SURFACE, "service", 0.3),
                ("route", ATTACK_SURFACE, "route", 0.3),
                ("technology", ATTACK_SURFACE, "technology", 0.2),
                ("identity", IDENTITY, "identity", 0.3),
                ("user", IDENTITY, "identity", 0.3),
                ("role", IDENTITY, "role", 0.3),
                ("auth_mechanism", IDENTITY, "auth_state", 0.4),
                ("workflow", BUSINESS_LOGIC, "workflow", 0.5),
                ("trust_boundary", BUSINESS_LOGIC, "trust_boundary", 0.4)):
            for node in graph.nodes(node_type):
                self.declare(dimension, subject_type, node["key"], subject_label=node.get("label"),
                             node_id=node["node_id"], importance=weight,
                             attributes={"graph_trust": node.get("trust")}, actor="attack-graph")
                declared += 1

        for endpoint in graph.nodes("endpoint"):
            attrs = endpoint.get("attributes", {}) or {}
            method = str(attrs.get("method", "")).upper()
            self.declare(ATTACK_SURFACE, "endpoint", endpoint["key"],
                         subject_label=endpoint.get("label"), node_id=endpoint["node_id"],
                         importance=self._endpoint_importance(graph, endpoint),
                         attributes={"method": method or None,
                                     "state_changing": bool(attrs.get("state_changing"))
                                     or method in _STATE_CHANGING_METHODS},
                         actor="attack-graph")
            declared += 1
            if method:
                self.declare(ATTACK_SURFACE, "method", method + " " + endpoint["key"],
                             subject_label=method, parent_subject_key=endpoint["key"],
                             node_id=endpoint["node_id"], importance=0.2, actor="attack-graph")
                declared += 1
            # An API operation is a cell of its own only when the surface says it is one; a
            # declared-but-unevidenced dimension would be an invented gap.
            operation = attrs.get("operation_id") or attrs.get("operationId")
            if operation:
                self.declare(ATTACK_SURFACE, "api_operation", str(operation),
                             subject_label=str(operation), parent_subject_key=endpoint["key"],
                             node_id=endpoint["node_id"], importance=0.5, actor="attack-graph")
                declared += 1
            for edge in graph.edges("ACCEPTS", src_id=endpoint["node_id"]):
                param = graph.get_node_by_id(edge["dst"])
                if param is None:
                    continue
                label = str(param.get("label") or param["key"])
                location = str((param.get("attributes", {}) or {}).get("location", "query"))
                self.declare(ATTACK_SURFACE, "parameter", param["key"], subject_label=label,
                             node_id=param["node_id"], parent_subject_key=endpoint["key"],
                             importance=0.5 if probeable_parameter(label) else 0.2,
                             attributes={"input_location": location,
                                         "probeable": probeable_parameter(label)},
                             actor="attack-graph")
                declared += 1
                self.declare(ATTACK_SURFACE, "input_location", location + " " + endpoint["key"],
                             subject_label=location, parent_subject_key=endpoint["key"],
                             importance=0.2, actor="attack-graph")
                declared += 1
                if location in ("form_body", "multipart"):
                    self.declare(ATTACK_SURFACE, "form", endpoint["key"],
                                 subject_label=endpoint.get("label"), node_id=endpoint["node_id"],
                                 importance=0.4, actor="attack-graph")
                    declared += 1

        # Authorization grains: an object with a declared owner, and a function restricted to a
        # role, are the two cells BOLA and BFLA testing is actually about.
        for obj in graph.nodes("object"):
            for edge in graph.edges("BELONGS_TO", src_id=obj["node_id"]):
                owner = graph.get_node_by_id(edge["dst"])
                self.declare(IDENTITY, "object_ownership", obj["key"],
                             subject_label=obj.get("label"), node_id=obj["node_id"],
                             identity=owner["key"] if owner else None, importance=0.6,
                             actor="attack-graph")
                declared += 1
        for edge in graph.edges("CAN_ACCESS"):
            src = graph.get_node_by_id(edge["src"])
            dst = graph.get_node_by_id(edge["dst"])
            if src is None or dst is None or src["node_type"] != "role":
                continue
            self.declare(IDENTITY, "function_access", dst["key"], subject_label=dst.get("label"),
                         node_id=dst["node_id"], identity=src["key"], importance=0.6,
                         attributes={"granted_by": "control_plane"}, actor="attack-graph")
            declared += 1
        return {"declared": declared, "items": self.counts()}

    # -- planner projection ----------------------------------------------------------------
    def _parameter_cell(self, target_node_id, parameter):
        """The (key, node_id) of the parameter a hypothesis is about, from the graph itself."""
        if self.graph is None or not target_node_id:
            return None, None
        for edge in self.graph.edges("ACCEPTS", src_id=target_node_id):
            node = self.graph.get_node_by_id(edge["dst"])
            if node is not None and str(node.get("label") or node["key"]) == str(parameter):
                return node["key"], node["node_id"]
        return None, None

    def cell_for_hypothesis(self, hyp_row, *, declare: bool = True):
        """The class cell a hypothesis is about: (subject, vulnerability class, identity).

        The grain follows the hypothesis itself: one naming a parameter covers that parameter,
        not the whole endpoint. That is the distinction the coverage model exists for -- a single
        tested parameter does not cover the endpoint's other inputs.
        """
        vclass = class_for_category(hyp_row.get("category"))
        if vclass is None:
            return None
        target_id = hyp_row.get("target_node_id")
        target = self.graph.get_node_by_id(target_id) if (self.graph and target_id) else None
        parameter = hyp_row.get("parameter")
        subject_type, subject_key, node_id, parent = "endpoint", None, target_id, None
        if parameter:
            key, pid = self._parameter_cell(target_id, parameter)
            target_key = (target or {}).get("key") or target_id
            subject_type = "parameter"
            subject_key = key or (str(target_key) + "?" + str(parameter))
            node_id = pid
            parent = (target or {}).get("key")
        elif target is not None:
            # The vulnerability-class dimension has no object grain: an object-level hypothesis
            # is covered at the endpoint that exposes it.
            subject_type = "endpoint" if target["node_type"] in ("endpoint", "route", "object") \
                else "parameter"
            subject_key = target["key"]
            parent = None
        else:
            subject_key = target_id
        if not subject_key:
            return None
        if not declare:
            return self.find(VULNERABILITY_CLASS, subject_type, subject_key,
                             vulnerability_class=vclass, identity=hyp_row.get("required_identity"))
        risk = {"critical": 0.9, "high": 0.7, "medium": 0.5, "low": 0.3}.get(
            str(hyp_row.get("risk", "medium")).lower(), 0.5)
        return self.declare(
            VULNERABILITY_CLASS, subject_type, subject_key,
            subject_label=str(parameter) if parameter else (
                (target or {}).get("label") or hyp_row.get("target_label")),
            node_id=node_id, parent_subject_key=parent, vulnerability_class=vclass,
            identity=hyp_row.get("required_identity"),
            importance=max(risk, float(hyp_row.get("confidence") or 0.0)),
            attributes={"category": hyp_row.get("category"),
                        "test_class": hyp_row.get("test_class"),
                        "state_changing": bool(hyp_row.get("state_changing"))},
            hypothesis_id=hyp_row.get("hypothesis_id"), actor="planner")

    def rollup_facets(self, cell, *, execution_id=None) -> list:
        """Mark the surface facets an executed test exercised as ``TESTED``.

        An endpoint, an HTTP method, a parameter, an input location and an identity are facets of
        a test rather than claims of their own: they have no verdict, so ``TESTED`` -- "a test
        really ran here" -- is the whole truth about them. Without this they would sit at
        ``NOT_TESTED`` for ever and the untested-surface list would name surface that had in fact
        been exercised. Only a real execution rolls up; nothing else moves these cells.
        """
        # The cell's own execution when the caller named none: a facet's whole claim is "a test
        # really ran here", so an event saying so without naming the test is the one thing it
        # must not be. The first lab engagement produced 28 such facets, from the one outcome
        # path that reports no execution id of its own.
        execution_id = execution_id or cell["last_execution_id"]
        endpoint_key = cell["parent_subject_key"] or cell["subject_key"]
        targets = []
        endpoint_cell = self.find(ATTACK_SURFACE, "endpoint", endpoint_key)
        if endpoint_cell is not None:
            targets.append(endpoint_cell)
            method = endpoint_cell["attributes"].get("method")
            if method:
                facet = self.find(ATTACK_SURFACE, "method", str(method) + " " + endpoint_key)
                if facet is not None:
                    targets.append(facet)
        if cell["subject_type"] == "parameter":
            param_cell = self.find(ATTACK_SURFACE, "parameter", cell["subject_key"])
            if param_cell is not None:
                targets.append(param_cell)
                location = param_cell["attributes"].get("input_location")
                if location:
                    facet = self.find(ATTACK_SURFACE, "input_location",
                                      str(location) + " " + endpoint_key)
                    if facet is not None:
                        targets.append(facet)
        if cell["identity"]:
            facet = self.find(IDENTITY, "identity", cell["identity"])
            if facet is not None:
                targets.append(facet)
        moved = []
        for target in targets:
            if target["executed"] or target["state"] in CONCLUSIVE_STATES:
                continue
            self._apply(target["item_id"], TESTED, actor="coverage-rollup",
                        reason="exercised by an executed test", executed=True,
                        execution_id=execution_id,
                        detail={"from_item": cell["item_id"],
                                "vulnerability_class": cell["vulnerability_class"]})
            moved.append(target["item_id"])
        return moved

    def start_for_hypothesis(self, hyp_row, *, execution_id=None, reason=None) -> dict | None:
        """Mark the cell a hypothesis is about as RUNNING, before its executor is called."""
        cell = self.cell_for_hypothesis(dict(hyp_row))
        if cell is None:
            return None
        return self.start(cell["item_id"], execution_id=execution_id, reason=reason)

    def declare_for_hypotheses(self, rows) -> dict:
        declared = []
        for row in rows:
            cell = self.cell_for_hypothesis(dict(row))
            if cell is not None:
                declared.append(cell["item_id"])
        return {"declared": len(declared), "item_ids": declared}

    @staticmethod
    def _hypothesis_state(row) -> tuple:
        status = str(row.get("status") or "")
        state = _HYPOTHESIS_STATES.get(status)
        reason = row.get("status_reason")
        if state is None:
            return INCONCLUSIVE, reason or ("unmapped_hypothesis_status:" + status)
        if state == BLOCKED and any(hint in str(reason or "").lower() for hint in _OPERATOR_HINTS):
            return NEEDS_OPERATOR, reason
        return state, reason

    def sync_from_hypotheses(self, rows) -> dict:
        """Fold planner hypothesis state into coverage. A conclusion still needs an execution."""
        updated, downgraded, unchanged = 0, 0, 0
        for row in rows:
            row = dict(row)
            cell = self.cell_for_hypothesis(row)
            if cell is None:
                continue
            state, reason = self._hypothesis_state(row)
            executed = bool(row.get("executed"))
            downgrade = requires_execution(state) and not executed
            if downgrade:
                state, reason = INCONCLUSIVE, "conclusion_without_execution"
            if cell["state"] == state and cell["executed"] == executed:
                # Nothing to fold: this hypothesis's status has not changed since the last sync.
                # The planner re-folds every hypothesis on every cycle, so without this a settled
                # cell collected one event per cycle for ever -- and because a sync carries no
                # validation record, each of those repeats was a conclusive event that looked
                # unjudged. `rollup_facets` has always skipped a settled target for the same
                # reason; this is that rule on the path that writes the conclusion.
                #
                # Counted before the downgrade tally, so a cell already sitting at INCONCLUSIVE
                # is not reported as downgraded again on every later cycle: the counter says what
                # this call did, not what remains true.
                unchanged += 1
                continue
            if downgrade:
                downgraded += 1
            self._apply(
                cell["item_id"], state, actor="planner", reason=reason, executed=executed,
                execution_id=row.get("last_execution_id"),
                evidence_refs=list(row.get("supporting_evidence") or []),
                detail={"hypothesis_id": row.get("hypothesis_id"),
                        "hypothesis_status": row.get("status")})
            updated += 1
        return {"updated": updated, "downgraded_without_execution": downgraded,
                "unchanged": unchanged}

    def record_hypothesis_outcome(self, hyp_row, disposition: str, result=None, *,
                                  executed=None) -> dict | None:
        """Record one hypothesis's outcome against its cell, straight after it ran.

        ``executed`` comes from the execution, never from the disposition: an executor that
        reports SUPPORTED without having reached the target leaves the cell INCONCLUSIVE, with
        the reason on the record.
        """
        row = dict(hyp_row)
        result = dict(result or {})
        cell = self.cell_for_hypothesis(row)
        if cell is None:
            return None
        ran = bool(result.get("executed", True)) if executed is None else bool(executed)
        state = disposition_to_state(disposition)
        reason = result.get("reason")
        if requires_execution(state) and not ran:
            state, reason = INCONCLUSIVE, "conclusion_without_execution"
        # A multi-request strategy (an authorization pair, a boolean triple) reports its
        # executions as a list and only sometimes a single `execution_id`; take whichever the
        # result actually carries rather than losing the reference.
        execution_id = result.get("execution_id") or next(
            (ref for ref in (result.get("execution_ids") or []) if ref), None)
        applied = self._apply(
            cell["item_id"], state, actor="planner", reason=reason, executed=ran,
            execution_id=execution_id,
            validation_record_id=result.get("validation_record_id"),
            finding_id=result.get("finding_id"),
            evidence_refs=list(result.get("evidence_refs") or []),
            detail={"hypothesis_id": row.get("hypothesis_id"), "disposition": disposition})
        return applied

    # -- reads ---------------------------------------------------------------------------
    def get(self, item_id: str) -> dict:
        return self._as_dict(self._row(item_id))

    def find(self, dimension: str, subject_type: str, subject_key: str, *,
             vulnerability_class=None, identity=None) -> dict | None:
        row = self.connection.execute(
            "SELECT * FROM coverage_items WHERE engagement_id=? AND dimension=? AND subject_type=? "
            "AND subject_key=? AND vulnerability_class=? AND identity=?",
            (self.engagement_id, dimension, subject_type, subject_key,
             vulnerability_class or "", identity or "")).fetchone()
        return self._as_dict(row) if row else None

    def items(self, *, dimension=None, subject_type=None, subject_key=None,
              vulnerability_class=None, identity=None, state=None, states=None, executed=None,
              parent_subject_key=None, hypothesis_id=None, finding_id=None,
              limit: int = 5000) -> list[dict]:
        clauses, params = ["engagement_id=?"], [self.engagement_id]
        for column, value in (("dimension", dimension), ("subject_type", subject_type),
                              ("subject_key", subject_key), ("state", state),
                              ("parent_subject_key", parent_subject_key),
                              ("hypothesis_id", hypothesis_id), ("finding_id", finding_id)):
            if value is not None:
                clauses.append(column + "=?")
                params.append(value)
        if vulnerability_class is not None:
            clauses.append("vulnerability_class=?")
            params.append(vulnerability_class or "")
        if identity is not None:
            clauses.append("identity=?")
            params.append(identity or "")
        if states:
            clauses.append("state IN (" + ",".join("?" for _ in states) + ")")
            params.extend(states)
        if executed is not None:
            clauses.append("executed=?")
            params.append(1 if executed else 0)
        rows = self.connection.execute(
            "SELECT * FROM coverage_items WHERE " + " AND ".join(clauses)
            + " ORDER BY importance DESC,dimension,subject_type,subject_key,vulnerability_class,"
              "identity,item_id LIMIT ?", (*params, int(limit))).fetchall()
        return [self._as_dict(row) for row in rows]

    def events(self, item_id: str | None = None, *, limit: int = 2000) -> list[dict]:
        if item_id is None:
            rows = self.connection.execute(
                "SELECT * FROM coverage_events WHERE engagement_id=? ORDER BY event_id LIMIT ?",
                (self.engagement_id, int(limit))).fetchall()
        else:
            rows = self.connection.execute(
                "SELECT * FROM coverage_events WHERE engagement_id=? AND item_id=? "
                "ORDER BY event_id LIMIT ?", (self.engagement_id, item_id, int(limit))).fetchall()
        return [{"event_id": row["event_id"], "item_id": row["item_id"],
                 "from_state": row["from_state"], "to_state": row["to_state"],
                 "actor": row["actor"], "reason": row["reason"],
                 "execution_id": row["execution_id"],
                 "validation_record_id": row["validation_record_id"],
                 "detail": json.loads(row["detail_json"]), "created_at": row["created_at"]}
                for row in rows]

    def counts(self) -> dict:
        rows = self.connection.execute(
            "SELECT dimension,state,executed,COUNT(*) AS n FROM coverage_items "
            "WHERE engagement_id=? GROUP BY dimension,state,executed", (self.engagement_id,)
        ).fetchall()
        by_dimension: dict = {}
        total = {"items": 0, "executed": 0, "concluded": 0, "gaps": 0}
        for row in rows:
            bucket = by_dimension.setdefault(row["dimension"], {"items": 0, "executed": 0,
                                                                "concluded": 0, "gaps": 0,
                                                                "by_state": {}})
            n = int(row["n"])
            bucket["items"] += n
            bucket["by_state"][row["state"]] = bucket["by_state"].get(row["state"], 0) + n
            executed = bool(row["executed"])
            concluded = executed and row["state"] in CONCLUSIVE_STATES
            bucket["executed"] += n if executed else 0
            bucket["concluded"] += n if concluded else 0
            bucket["gaps"] += 0 if concluded else n
            total["items"] += n
            total["executed"] += n if executed else 0
            total["concluded"] += n if concluded else 0
            total["gaps"] += 0 if concluded else n
        return {"total": total, "by_dimension": by_dimension}

    @staticmethod
    def _as_dict(row) -> dict:
        state, executed = row["state"], bool(row["executed"])
        return {
            "item_id": row["item_id"], "engagement_id": row["engagement_id"],
            "dimension": row["dimension"], "subject_type": row["subject_type"],
            "subject_key": row["subject_key"], "subject_label": row["subject_label"],
            "node_id": row["node_id"], "parent_subject_key": row["parent_subject_key"],
            "vulnerability_class": row["vulnerability_class"] or None,
            "identity": row["identity"] or None, "state": state,
            "state_reason": row["state_reason"], "executed": executed,
            "attempts": int(row["attempts"]), "hypothesis_id": row["hypothesis_id"],
            "last_execution_id": row["last_execution_id"],
            "validation_record_id": row["validation_record_id"], "finding_id": row["finding_id"],
            "evidence_refs": json.loads(row["evidence_refs_json"]),
            "importance": float(row["importance"]),
            "attributes": json.loads(row["attributes_json"]),
            "first_seen_at": row["first_seen_at"], "updated_at": row["updated_at"],
            "is_gap": is_gap(state, executed),
        }
