"""Agent sessions: what makes a specialist an instance rather than a prompt.

A specialist used to be a markdown file plus one subprocess call. Nothing persisted that it
had been *instantiated*, so there was no identity to reason about, no isolated state, no
activity history and no way to recover one that died mid-task.

An :class:`AgentSession` is a persisted row with:

* its own identity (``session_id``) and the contract it was created under;
* the task it was assigned and the Skills that were injected;
* explicit completion criteria;
* isolated state — a session can only read and write its own ``state_json``;
* an append-only activity history;
* a lease, so a session whose worker died is recoverable rather than silently stuck;
* the provider and model that actually did the reasoning, for evidence provenance.

Isolation is by construction: every accessor filters on ``session_id`` *and*
``engagement_id``, so one engagement's session can never read another's, and a session cannot
reach a sibling's state even inside the same engagement.
"""
from __future__ import annotations

import json
import os
import time

from core.redaction import redact_value
from core.store import new_id, utc_now

STATUSES = ("created", "running", "completed", "failed", "cancelled", "timed_out", "interrupted")
TERMINAL = frozenset({"completed", "failed", "cancelled", "timed_out"})


class AgentSessionError(RuntimeError):
    pass


def _json(value) -> str:
    return json.dumps(value, sort_keys=True, default=str)


class AgentSessionStore:
    """Persistence for agent sessions. One instance per database connection (per thread)."""

    def __init__(self, connection, engagement_id: str, *, lease_seconds: float = 300.0,
                 clock=time.time):
        self.connection = connection
        self.engagement_id = engagement_id
        self.lease_seconds = float(lease_seconds)
        self.clock = clock

    def _immediate(self):
        connection = self.connection

        class _Tx:
            def __enter__(inner):
                inner.nested = connection.in_transaction
                if not inner.nested:
                    connection.execute("BEGIN IMMEDIATE")
                return inner

            def __exit__(inner, exc_type, *_):
                if inner.nested:
                    return False
                if exc_type is None:
                    connection.commit()
                else:
                    connection.rollback()
                return False

        return _Tx()

    # -- lifecycle ---------------------------------------------------------------------
    def create(self, *, agent: str, task_id: str | None, contract: dict | None = None,
               skill_ids=(), completion_criteria=(), provider: str | None = None,
               model: str | None = None, worker_id: str | None = None) -> str:
        session_id = new_id("agsess")
        now = utc_now()
        with self._immediate():
            self.connection.execute(
                """INSERT INTO agent_sessions(session_id,engagement_id,task_id,agent,worker_id,
                   status,provider,model,contract_json,state_json,skill_ids_json,
                   completion_criteria_json,lease_expires_epoch,created_at,updated_at)
                   VALUES(?,?,?,?,?,'created',?,?,?,'{}',?,?,?,?,?)""",
                (session_id, self.engagement_id, task_id, agent,
                 worker_id or f"pid{os.getpid()}", provider, model,
                 _json(redact_value(contract or {})), _json(list(skill_ids)),
                 _json(list(completion_criteria)),
                 self.clock() + self.lease_seconds, now, now))
            self._event(session_id, "session.created",
                        {"agent": agent, "task_id": task_id, "provider": provider,
                         "model": model, "skills": list(skill_ids)})
        return session_id

    def _event(self, session_id: str, event_type: str, detail: dict | None = None) -> None:
        self.connection.execute(
            """INSERT INTO agent_session_events(session_id,engagement_id,event_type,detail_json,created_at)
               VALUES(?,?,?,?,?)""",
            (session_id, self.engagement_id, event_type,
             _json(redact_value(detail or {})), utc_now()))

    def record(self, session_id: str, event_type: str, detail: dict | None = None) -> None:
        """Append to a session's activity history."""
        with self._immediate():
            self._require(session_id)
            self._event(session_id, event_type, detail)

    def _require(self, session_id: str):
        row = self.connection.execute(
            "SELECT * FROM agent_sessions WHERE session_id=? AND engagement_id=?",
            (session_id, self.engagement_id)).fetchone()
        if row is None:
            # A session of another engagement is indistinguishable from a missing one.
            raise AgentSessionError("Unknown agent session: " + str(session_id))
        return row

    def transition(self, session_id: str, status: str, *, detail: dict | None = None,
                   expected=None) -> str:
        if status not in STATUSES:
            raise AgentSessionError("Unknown session status: " + str(status))
        now = utc_now()
        with self._immediate():
            row = self._require(session_id)
            current = row["status"]
            if current in TERMINAL:
                raise AgentSessionError(f"Session is already {current}")
            if expected is not None and current not in expected:
                raise AgentSessionError(f"Session is {current}, expected one of {sorted(expected)}")
            fields = {"status": status, "updated_at": now}
            if status == "running":
                fields["started_at"] = row["started_at"] or now
                fields["started_epoch"] = row["started_epoch"] or time.time()
                fields["lease_expires_epoch"] = self.clock() + self.lease_seconds
            if status in TERMINAL or status == "interrupted":
                fields["finished_at"] = now
                fields["finished_epoch"] = time.time()
                fields["lease_expires_epoch"] = None
            sets = ", ".join(f"{key}=?" for key in fields)
            updated = self.connection.execute(
                f"UPDATE agent_sessions SET {sets} WHERE session_id=? AND status=?",
                (*fields.values(), session_id, current))
            if updated.rowcount != 1:
                raise AgentSessionError("Concurrent transition lost the race for " + session_id)
            self._event(session_id, "session." + status, detail)
        return status

    def heartbeat(self, session_id: str) -> None:
        with self._immediate():
            self.connection.execute(
                "UPDATE agent_sessions SET lease_expires_epoch=?,updated_at=? "
                "WHERE session_id=? AND engagement_id=? AND status='running'",
                (self.clock() + self.lease_seconds, utc_now(), session_id, self.engagement_id))

    def set_provenance(self, session_id: str, *, provider: str, model: str) -> None:
        """Record which provider and model actually answered (Phase 10 provenance)."""
        with self._immediate():
            self._require(session_id)
            self.connection.execute(
                "UPDATE agent_sessions SET provider=?,model=?,updated_at=? WHERE session_id=?",
                (provider, model, utc_now(), session_id))

    # -- isolated state ----------------------------------------------------------------
    def state(self, session_id: str) -> dict:
        return json.loads(self._require(session_id)["state_json"])

    def update_state(self, session_id: str, changes: dict) -> dict:
        """Merge ``changes`` into this session's own state and nothing else's."""
        if not isinstance(changes, dict):
            raise AgentSessionError("Session state updates must be objects")
        with self._immediate():
            row = self._require(session_id)
            merged = {**json.loads(row["state_json"]), **changes}
            self.connection.execute(
                "UPDATE agent_sessions SET state_json=?,updated_at=? WHERE session_id=?",
                (_json(redact_value(merged)), utc_now(), session_id))
        return merged

    # -- reads -------------------------------------------------------------------------
    def get(self, session_id: str) -> dict:
        return self._as_dict(self._require(session_id))

    def list(self, *, status: str | None = None, task_id: str | None = None,
             agent: str | None = None) -> list[dict]:
        clauses, params = ["engagement_id=?"], [self.engagement_id]
        for column, value in (("status", status), ("task_id", task_id), ("agent", agent)):
            if value is not None:
                clauses.append(f"{column}=?")
                params.append(value)
        rows = self.connection.execute(
            "SELECT * FROM agent_sessions WHERE " + " AND ".join(clauses)
            + " ORDER BY created_at,session_id", params).fetchall()
        return [self._as_dict(row) for row in rows]

    def history(self, session_id: str) -> list[dict]:
        self._require(session_id)
        rows = self.connection.execute(
            "SELECT event_type,detail_json,created_at FROM agent_session_events "
            "WHERE session_id=? AND engagement_id=? ORDER BY event_id",
            (session_id, self.engagement_id)).fetchall()
        return [{"event": row["event_type"], "detail": json.loads(row["detail_json"]),
                 "at": row["created_at"]} for row in rows]

    def active_count(self) -> int:
        return self.connection.execute(
            "SELECT COUNT(*) AS n FROM agent_sessions WHERE engagement_id=? AND status='running'",
            (self.engagement_id,)).fetchone()["n"]

    # -- recovery ----------------------------------------------------------------------
    def reconcile_stale(self) -> list[dict]:
        """Mark sessions whose lease lapsed as ``interrupted``; never re-runs anything.

        A session is only considered abandoned once its lease has expired, so a long-running
        specialist that is heartbeating is never mistaken for a crash.
        """
        rows = self.connection.execute(
            "SELECT session_id,status FROM agent_sessions WHERE engagement_id=? "
            "AND status IN ('created','running') AND lease_expires_epoch IS NOT NULL "
            "AND lease_expires_epoch < ?", (self.engagement_id, self.clock())).fetchall()
        recovered = []
        for row in rows:
            try:
                self.transition(row["session_id"], "interrupted",
                                detail={"reason": "lease expired; worker presumed dead"})
            except AgentSessionError:
                continue           # settled concurrently by its live owner: leave it alone
            recovered.append({"session_id": row["session_id"], "from": row["status"]})
        return recovered

    def concurrency_windows(self) -> dict:
        """Which specialists were active at the same time, from persisted timestamps.

        This is the framework's own record, independent of any test instrumentation: each
        pair here is two agent sessions whose execution windows genuinely overlapped.
        """
        rows = [item for item in self.list()
                if item["started_epoch"] is not None]
        windows = [(item["session_id"], item["agent"], item["task_id"],
                    item["started_epoch"],
                    item["finished_epoch"] if item["finished_epoch"] is not None
                    else self.clock())
                   for item in rows]
        overlaps = []
        for index, (id_a, agent_a, task_a, start_a, end_a) in enumerate(windows):
            for id_b, agent_b, task_b, start_b, end_b in windows[index + 1:]:
                if start_a < end_b and start_b < end_a:
                    overlaps.append({
                        "sessions": [id_a, id_b], "agents": [agent_a, agent_b],
                        "task_ids": [task_a, task_b],
                        "overlap_seconds": round(min(end_a, end_b) - max(start_a, start_b), 4)})
        peak = 0
        boundaries = sorted(
            [(start, 1) for _, _, _, start, _ in windows]
            + [(end, -1) for _, _, _, _, end in windows])
        active = 0
        for _, delta in boundaries:
            active += delta
            peak = max(peak, active)
        return {
            "sessions": [
                {"session_id": item["session_id"], "agent": item["agent"],
                 "task_id": item["task_id"], "status": item["status"],
                 "provider": item["provider"], "model": item["model"],
                 "started_at": item["started_at"], "finished_at": item["finished_at"],
                 "started_epoch": item["started_epoch"],
                 "finished_epoch": item["finished_epoch"],
                 "duration_seconds": round(item["finished_epoch"] - item["started_epoch"], 4)
                 if item["finished_epoch"] and item["started_epoch"] else None}
                for item in rows],
            "overlapping_pairs": overlaps,
            "peak_simultaneous_sessions": peak,
        }

    @staticmethod
    def _as_dict(row) -> dict:
        return {
            "session_id": row["session_id"], "engagement_id": row["engagement_id"],
            "task_id": row["task_id"], "agent": row["agent"], "worker_id": row["worker_id"],
            "status": row["status"], "provider": row["provider"], "model": row["model"],
            "contract": json.loads(row["contract_json"]),
            "state": json.loads(row["state_json"]),
            "skill_ids": json.loads(row["skill_ids_json"]),
            "completion_criteria": json.loads(row["completion_criteria_json"]),
            "started_at": row["started_at"], "finished_at": row["finished_at"],
            "started_epoch": row["started_epoch"], "finished_epoch": row["finished_epoch"],
            "created_at": row["created_at"], "updated_at": row["updated_at"],
        }
