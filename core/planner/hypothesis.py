"""Vulnerability-hypothesis model, lifecycle and persistence.

A hypothesis is an evidence-anchored, testable claim about one target entity. Its status
follows an explicit lifecycle; the discovering step can never jump straight to a confirmed
finding (that is the validation engine's job). Hypotheses deduplicate on a deterministic
signature so the same (category, target, identity) is tracked once.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field

from core.store import utc_now


class PlannerError(ValueError):
    pass


# Lifecycle. SUPPORTED/REFUTED are terminal.
STATUSES = ("PROPOSED", "READY", "RUNNING", "SUPPORTED", "REFUTED", "INCONCLUSIVE", "BLOCKED", "DEFERRED")
_TRANSITIONS = {
    "PROPOSED": {"READY", "BLOCKED", "DEFERRED"},
    "READY": {"RUNNING", "DEFERRED", "BLOCKED"},
    "RUNNING": {"SUPPORTED", "REFUTED", "INCONCLUSIVE", "BLOCKED"},
    "BLOCKED": {"READY", "DEFERRED"},
    "DEFERRED": {"READY", "BLOCKED"},
    "INCONCLUSIVE": {"DEFERRED", "READY"},
    "SUPPORTED": set(),
    "REFUTED": set(),
}


def can_transition(current: str, new: str) -> bool:
    if current not in _TRANSITIONS:
        return False
    return new == current or new in _TRANSITIONS[current]


def hypothesis_id(engagement_id: str, category: str, target_node_id: str | None,
                  required_identity: str | None, parameter: str | None = None,
                  location: str | None = None) -> str:
    """The identity of a hypothesis: a hash of what it is a hypothesis *about*.

    `parameter` is appended only when set, so every id minted before this column existed
    hashes to exactly the same value and historical engagements keep their rows. When it is
    set, two parameters of one endpoint become two hypotheses instead of colliding into one
    -- which is what lets both actually be tested.

    `location` is appended on the same terms and for the same reason, with "query" treated
    as unset: it was the only location that existed when these ids were first minted, so
    every query hypothesis keeps the id it already had, while the same NAME in a header and
    in a query string stops colliding -- two transports are two tests with two answers.
    """
    parts = [engagement_id, category, target_node_id or "", required_identity or ""]
    if parameter:
        parts.append(str(parameter))
    if location and str(location) != "query":
        parts.append("@" + str(location))
    return "hyp_" + hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()[:24]


@dataclass
class Hypothesis:
    engagement_id: str
    category: str
    test_class: str
    proposed_test: str
    target_node_id: str | None = None
    target_label: str | None = None
    skill: str | None = None
    required_identity: str | None = None
    required_state: str | None = None
    preconditions: list = field(default_factory=list)
    supporting_evidence: list = field(default_factory=list)
    contradictory_evidence: list = field(default_factory=list)
    expected_outcomes: str | None = None
    risk: str = "medium"
    state_changing: bool = False
    confidence: float = 0.0
    #: The request parameter this hypothesis is about, when it is about one. Part of its identity.
    parameter: str | None = None
    #: Where that parameter's value travels: see `core.probes.PROBE_LOCATIONS`. None and
    #: "query" mean the same thing and hash the same way, so legacy rows are unaffected.
    location: str | None = None

    @property
    def id(self) -> str:
        return hypothesis_id(self.engagement_id, self.category, self.target_node_id,
                             self.required_identity, self.parameter, self.location)


class HypothesisStore:
    def __init__(self, connection, engagement_id: str):
        self.connection = connection
        self.engagement_id = engagement_id

    def upsert(self, hyp: Hypothesis) -> str:
        hid = hyp.id
        now = utc_now()
        with self.connection:
            row = self.connection.execute(
                "SELECT hypothesis_id FROM planner_hypotheses WHERE hypothesis_id=? AND engagement_id=?",
                (hid, self.engagement_id)).fetchone()
            if row is None:
                self.connection.execute(
                    "INSERT INTO planner_hypotheses(hypothesis_id,engagement_id,category,test_class,skill,"
                    "target_node_id,target_label,required_identity,required_state,preconditions_json,"
                    "supporting_evidence_json,contradictory_evidence_json,proposed_test,expected_outcomes,"
                    "risk,state_changing,confidence,parameter,location,score,score_breakdown_json,"
                    "status,created_at,updated_at) "
                    "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,0,'{}','PROPOSED',?,?)",
                    (hid, self.engagement_id, hyp.category, hyp.test_class, hyp.skill,
                     hyp.target_node_id, hyp.target_label, hyp.required_identity, hyp.required_state,
                     json.dumps(hyp.preconditions), json.dumps(hyp.supporting_evidence),
                     json.dumps(hyp.contradictory_evidence), hyp.proposed_test, hyp.expected_outcomes,
                     hyp.risk, 1 if hyp.state_changing else 0, float(hyp.confidence),
                     hyp.parameter, hyp.location, now, now))
            else:
                # Refresh evidence/confidence without disturbing the lifecycle status.
                self.connection.execute(
                    "UPDATE planner_hypotheses SET supporting_evidence_json=?,contradictory_evidence_json=?,"
                    "confidence=MAX(confidence,?),updated_at=? WHERE hypothesis_id=? AND engagement_id=?",
                    (json.dumps(hyp.supporting_evidence), json.dumps(hyp.contradictory_evidence),
                     float(hyp.confidence), now, hid, self.engagement_id))
        return hid

    def get(self, hid: str) -> dict | None:
        row = self.connection.execute(
            "SELECT * FROM planner_hypotheses WHERE hypothesis_id=? AND engagement_id=?",
            (hid, self.engagement_id)).fetchone()
        return self._row(row) if row else None

    def list(self, status: str | None = None) -> list[dict]:
        if status is None:
            rows = self.connection.execute(
                "SELECT * FROM planner_hypotheses WHERE engagement_id=? ORDER BY score DESC,hypothesis_id",
                (self.engagement_id,)).fetchall()
        else:
            rows = self.connection.execute(
                "SELECT * FROM planner_hypotheses WHERE engagement_id=? AND status=? ORDER BY score DESC,hypothesis_id",
                (self.engagement_id, status)).fetchall()
        return [self._row(row) for row in rows]

    def set_status(self, hid: str, new_status: str, reason: str | None = None) -> None:
        if new_status not in STATUSES:
            raise PlannerError("Unknown status: " + str(new_status))
        current = self.get(hid)
        if current is None:
            raise PlannerError("Unknown hypothesis: " + str(hid))
        if not can_transition(current["status"], new_status):
            raise PlannerError(f"Invalid hypothesis transition {current['status']} -> {new_status}")
        with self.connection:
            self.connection.execute(
                "UPDATE planner_hypotheses SET status=?,status_reason=?,"
                "attempts=attempts+?,updated_at=? WHERE hypothesis_id=? AND engagement_id=?",
                (new_status, reason, 1 if new_status == "RUNNING" else 0, utc_now(), hid, self.engagement_id))

    def set_score(self, hid: str, score: float, breakdown: dict) -> None:
        with self.connection:
            self.connection.execute(
                "UPDATE planner_hypotheses SET score=?,score_breakdown_json=?,updated_at=? "
                "WHERE hypothesis_id=? AND engagement_id=?",
                (float(score), json.dumps(breakdown, sort_keys=True), utc_now(), hid, self.engagement_id))

    def record_attempt(self, hid: str, fingerprint: str, execution_id: str | None = None) -> None:
        """Remember the context this attempt ran against (see core/planner/context.py)."""
        with self.connection:
            self.connection.execute(
                "UPDATE planner_hypotheses SET attempt_fingerprint=?,last_execution_id=COALESCE(?,last_execution_id),"
                "updated_at=? WHERE hypothesis_id=? AND engagement_id=?",
                (fingerprint, execution_id, utc_now(), hid, self.engagement_id))

    def mark_executed(self, hid: str) -> None:
        with self.connection:
            self.connection.execute(
                "UPDATE planner_hypotheses SET executed=1,updated_at=? WHERE hypothesis_id=? AND engagement_id=?",
                (utc_now(), hid, self.engagement_id))

    def set_evidence_requests(self, hid: str, requests) -> None:
        with self.connection:
            self.connection.execute(
                "UPDATE planner_hypotheses SET evidence_requests_json=?,updated_at=? "
                "WHERE hypothesis_id=? AND engagement_id=?",
                (json.dumps(list(requests or [])), utc_now(), hid, self.engagement_id))

    def set_last_execution(self, hid: str, execution_id: str | None) -> None:
        if execution_id:
            with self.connection:
                self.connection.execute(
                    "UPDATE planner_hypotheses SET last_execution_id=?,updated_at=? "
                    "WHERE hypothesis_id=? AND engagement_id=?",
                    (execution_id, utc_now(), hid, self.engagement_id))

    def add_evidence(self, hid: str, refs, *, supporting: bool = True) -> None:
        current = self.get(hid)
        if current is None:
            raise PlannerError("Unknown hypothesis: " + str(hid))
        column = "supporting_evidence_json" if supporting else "contradictory_evidence_json"
        key = "supporting_evidence" if supporting else "contradictory_evidence"
        merged = list(dict.fromkeys(list(current[key]) + list(refs)))
        with self.connection:
            self.connection.execute(
                f"UPDATE planner_hypotheses SET {column}=?,updated_at=? WHERE hypothesis_id=? AND engagement_id=?",
                (json.dumps(merged), utc_now(), hid, self.engagement_id))

    @staticmethod
    def _row(row) -> dict:
        return {
            "hypothesis_id": row["hypothesis_id"], "category": row["category"],
            "test_class": row["test_class"], "skill": row["skill"],
            "target_node_id": row["target_node_id"], "target_label": row["target_label"],
            "required_identity": row["required_identity"], "required_state": row["required_state"],
            # Read back explicitly: without this the executor cannot see which parameter the
            # hypothesis is about, falls back to the shared ranking, and every parameter of an
            # endpoint sends the SAME request -- duplicated work that also hides the gap.
            "parameter": row["parameter"],
            # Same reason as `parameter` above: without reading it back the executor cannot
            # see which transport the hypothesis is about and would probe the query string.
            "location": row["location"],
            "preconditions": json.loads(row["preconditions_json"]),
            "supporting_evidence": json.loads(row["supporting_evidence_json"]),
            "contradictory_evidence": json.loads(row["contradictory_evidence_json"]),
            "proposed_test": row["proposed_test"], "expected_outcomes": row["expected_outcomes"],
            "risk": row["risk"], "state_changing": bool(row["state_changing"]),
            "confidence": row["confidence"], "score": row["score"],
            "score_breakdown": json.loads(row["score_breakdown_json"]),
            "status": row["status"], "status_reason": row["status_reason"], "attempts": row["attempts"],
            "attempt_fingerprint": row["attempt_fingerprint"],
            "evidence_requests": json.loads(row["evidence_requests_json"]),
            "last_execution_id": row["last_execution_id"], "executed": bool(row["executed"]),
        }
