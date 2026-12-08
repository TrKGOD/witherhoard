"""Independent adjudication of hypotheses shared between specialists.

Phase 10. When specialists work in parallel and publish to a shared bus, a new failure mode
appears that the single-agent pipeline did not have: agent A publishes a hypothesis, then A
publishes "evidence" for it, and nothing in the data distinguishes that from two independent
specialists reaching the same conclusion. This module makes the difference explicit and
deterministic.

The rule is the operating contract's rule 9 — *the proposing agent cannot be the sole
validator* — applied to bus discoveries:

``confirmed``
    An **independent** specialist corroborated it and every evidence reference on that
    corroboration verifies in the Evidence Vault.
``likely``
    It is corroborated, but not independently (same agent), or the corroborating evidence does
    not verify, or there is no evidence attached at all. A hypothesis an agent supports by
    itself can never climb above this.
``inconclusive``
    Nothing corroborates it yet.
``rejected``
    An independent specialist refuted it with verified evidence.

"Independent" means a different agent *and* a different session *and* a different originating
task. Two tasks of the same specialist, or one session publishing twice, are the same voice.

Every adjudication is persisted with the execution provenance of both sides — agent, provider,
model, session, task — and an integrity hash over that material, so a verdict can be attributed
after the fact and cannot be silently edited. This module reads; it never changes a
discovery, a finding or an evidence artifact.
"""
from __future__ import annotations

import json

from core.store import new_id, utc_now
from core.validation_engine.records import integrity_hash

#: In ascending order of strength. Used to decide whether new information improves a verdict.
VERDICTS = ("rejected", "inconclusive", "likely", "confirmed")


class CorroborationError(ValueError):
    pass


def _payload(row) -> dict:
    try:
        value = json.loads(row["payload_json"] or "{}")
    except (TypeError, ValueError):
        return {}
    return value if isinstance(value, dict) else {}


def _refs(row) -> list:
    try:
        value = json.loads(row["evidence_refs_json"] or "[]")
    except (TypeError, ValueError):
        return []
    return [item for item in value if isinstance(item, str)] if isinstance(value, list) else []


def _subject(row) -> str | None:
    """Which hypothesis this evidence or refutation speaks to."""
    payload = _payload(row)
    for field in ("supports", "refutes", "hypothesis", "hypothesis_key"):
        value = payload.get(field)
        if isinstance(value, str) and value.strip():
            return value.strip()
    # A bare key match is the fallback: publishing evidence under the hypothesis' own key.
    return row["key"]


class HypothesisAdjudicator:
    """Decides Confirmed / Likely / Inconclusive / Rejected for bus hypotheses."""

    def __init__(self, connection, engagement_id: str, *, vault=None):
        self.connection = connection
        self.engagement_id = engagement_id
        self.vault = vault

    # -- provenance ---------------------------------------------------------------------
    def _provenance(self, row) -> dict:
        """Who produced this discovery: agent, session, originating task, provider, model."""
        provider = model = None
        session_id = row["session_id"]
        if session_id:
            session = self.connection.execute(
                "SELECT provider, model FROM agent_sessions WHERE session_id=?",
                (session_id,)).fetchone()
            if session is not None:
                provider, model = session["provider"], session["model"]
        return {"agent": row["published_by"], "session_id": session_id,
                "task_id": row["task_id"], "provider": provider, "model": model,
                "discovery_id": row["discovery_id"], "trust": row["trust"],
                "confidence": row["confidence"], "published_at": row["created_at"]}

    @staticmethod
    def _independent(proposer: dict, other: dict) -> bool:
        """A different agent, in a different session, from a different task."""
        if proposer["agent"] == other["agent"]:
            return False
        if proposer["session_id"] and proposer["session_id"] == other["session_id"]:
            return False
        if proposer["task_id"] and proposer["task_id"] == other["task_id"]:
            return False
        return True

    def _evidence_verified(self, refs) -> tuple[bool, list]:
        """True only when every reference resolves AND its stored digest still matches.

        With no vault wired in we can still prove the reference belongs to this engagement,
        but we must not claim the bytes were verified, so the answer is False.
        """
        if not refs:
            return False, []
        hashes = []
        for ref in refs:
            row = self.connection.execute(
                "SELECT sha256 FROM evidence WHERE evidence_id=? AND engagement_id=?",
                (ref, self.engagement_id)).fetchone()
            if row is None:
                return False, hashes
            hashes.append({"evidence_id": ref, "sha256": row["sha256"]})
            if self.vault is None:
                continue
            try:
                integrity = self.vault.verify(ref)
            except Exception:
                return False, hashes
            if not (integrity or {}).get("valid"):
                return False, hashes
        return self.vault is not None, hashes

    # -- reading the bus ----------------------------------------------------------------
    def _rows(self, kinds) -> list:
        placeholders = ",".join("?" for _ in kinds)
        return self.connection.execute(
            f"""SELECT * FROM discoveries
                WHERE engagement_id=? AND kind IN ({placeholders}) AND superseded_by IS NULL
                ORDER BY sequence""",
            (self.engagement_id, *kinds)).fetchall()

    def hypotheses(self) -> list[str]:
        return [row["key"] for row in self._rows(("hypothesis",))]

    # -- the judgement ------------------------------------------------------------------
    def adjudicate(self, hypothesis_key: str, *, persist: bool = True) -> dict:
        """Judge one hypothesis against everything the bus holds about it."""
        proposals = [row for row in self._rows(("hypothesis",))
                     if row["key"] == hypothesis_key]
        if not proposals:
            raise CorroborationError(
                "No hypothesis published under key: " + str(hypothesis_key))
        proposal = proposals[0]
        proposer = self._provenance(proposal)

        supports, refutes = [], []
        for row in self._rows(("evidence", "refutation")):
            if _subject(row) != hypothesis_key:
                continue
            provenance = self._provenance(row)
            verified, hashes = self._evidence_verified(_refs(row))
            entry = {**provenance, "evidence_refs": _refs(row),
                     "evidence_verified": verified, "evidence_hashes": hashes,
                     "independent": self._independent(proposer, provenance)}
            (refutes if row["kind"] == "refutation" else supports).append(entry)

        decision = self._decide(proposer, supports, refutes)
        record = {
            "adjudication_id": new_id("adj"),
            "engagement_id": self.engagement_id,
            "hypothesis_key": hypothesis_key,
            "asset": proposal["asset"],
            "verdict": decision["verdict"],
            "reason": decision["reason"],
            "proposed_by": proposer["agent"],
            "proposer_session_id": proposer["session_id"],
            "proposer_task_id": proposer["task_id"],
            "proposer_provider": proposer["provider"],
            "proposer_model": proposer["model"],
            "corroborated_by": (decision["deciding"] or {}).get("agent"),
            "corroborator_session_id": (decision["deciding"] or {}).get("session_id"),
            "corroborator_task_id": (decision["deciding"] or {}).get("task_id"),
            "corroborator_provider": (decision["deciding"] or {}).get("provider"),
            "corroborator_model": (decision["deciding"] or {}).get("model"),
            "independent": bool((decision["deciding"] or {}).get("independent")),
            "evidence_verified": bool((decision["deciding"] or {}).get("evidence_verified")),
            "evidence_refs": (decision["deciding"] or {}).get("evidence_refs", []),
            "provenance": {"proposer": proposer, "supports": supports, "refutes": refutes},
            "created_at": utc_now(),
        }
        record["integrity_hash"] = integrity_hash(
            {key: value for key, value in record.items() if key != "adjudication_id"})
        if persist:
            self._persist(record)
        return record

    @staticmethod
    def _decide(proposer: dict, supports: list, refutes: list) -> dict:
        """The verdict ladder. Deterministic: no model is consulted."""
        independent_refutation = next(
            (item for item in refutes if item["independent"] and item["evidence_verified"]), None)
        if independent_refutation is not None:
            return {"verdict": "rejected", "deciding": independent_refutation,
                    "reason": "an independent specialist refuted it with verified evidence"}

        independent_support = next(
            (item for item in supports if item["independent"] and item["evidence_verified"]), None)
        if independent_support is not None:
            return {"verdict": "confirmed", "deciding": independent_support,
                    "reason": "independently corroborated with verified evidence"}

        unverified_independent = next(
            (item for item in supports if item["independent"]), None)
        if unverified_independent is not None:
            return {"verdict": "likely", "deciding": unverified_independent,
                    "reason": "independently corroborated, but its evidence is not verified"}

        own_support = next((item for item in supports if not item["independent"]), None)
        if own_support is not None:
            # This is the self-confirmation case the contract forbids. It is recorded, and it
            # stops here: the proposing agent's own evidence never produces "confirmed".
            return {"verdict": "likely", "deciding": own_support,
                    "reason": ("only the proposing agent corroborates it; independent "
                               "validation is still required")}

        unverified_refutation = next((item for item in refutes if item["independent"]), None)
        if unverified_refutation is not None:
            return {"verdict": "inconclusive", "deciding": unverified_refutation,
                    "reason": "refuted without verified evidence; treated as unresolved"}

        return {"verdict": "inconclusive", "deciding": None,
                "reason": "no corroborating or refuting evidence has been published"}

    def _persist(self, record: dict) -> None:
        self.connection.execute(
            """INSERT INTO hypothesis_adjudications(
                   adjudication_id,engagement_id,hypothesis_key,asset,verdict,reason,
                   proposed_by,proposer_session_id,proposer_task_id,proposer_provider,
                   proposer_model,corroborated_by,corroborator_session_id,
                   corroborator_task_id,corroborator_provider,corroborator_model,
                   independent,evidence_verified,evidence_refs_json,provenance_json,
                   integrity_hash,created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (record["adjudication_id"], record["engagement_id"], record["hypothesis_key"],
             record["asset"], record["verdict"], record["reason"], record["proposed_by"],
             record["proposer_session_id"], record["proposer_task_id"],
             record["proposer_provider"], record["proposer_model"], record["corroborated_by"],
             record["corroborator_session_id"], record["corroborator_task_id"],
             record["corroborator_provider"], record["corroborator_model"],
             int(record["independent"]), int(record["evidence_verified"]),
             json.dumps(record["evidence_refs"], sort_keys=True),
             json.dumps(record["provenance"], sort_keys=True, default=str),
             record["integrity_hash"], record["created_at"]))
        self.connection.commit()

    # -- reporting ----------------------------------------------------------------------
    def adjudicate_all(self, *, persist: bool = True) -> list[dict]:
        seen, records = set(), []
        for key in self.hypotheses():
            if key in seen:
                continue
            seen.add(key)
            records.append(self.adjudicate(key, persist=persist))
        return records

    def history(self, hypothesis_key: str | None = None) -> list[dict]:
        if hypothesis_key is None:
            rows = self.connection.execute(
                """SELECT * FROM hypothesis_adjudications WHERE engagement_id=?
                   ORDER BY created_at, adjudication_id""", (self.engagement_id,)).fetchall()
        else:
            rows = self.connection.execute(
                """SELECT * FROM hypothesis_adjudications WHERE engagement_id=? AND
                   hypothesis_key=? ORDER BY created_at, adjudication_id""",
                (self.engagement_id, hypothesis_key)).fetchall()
        return [dict(row) for row in rows]

    def summary(self) -> dict:
        """Counts per verdict for the latest adjudication of each hypothesis."""
        latest: dict = {}
        for row in self.history():
            latest[row["hypothesis_key"]] = row["verdict"]
        counts = {verdict: 0 for verdict in VERDICTS}
        for verdict in latest.values():
            counts[verdict] = counts.get(verdict, 0) + 1
        return {"hypotheses": len(latest), "by_verdict": counts,
                "confirmed_requires_independent_validation": True}

    def verify(self, adjudication_id: str) -> bool:
        """Recompute the integrity hash over the stored material."""
        row = self.connection.execute(
            "SELECT * FROM hypothesis_adjudications WHERE adjudication_id=? AND engagement_id=?",
            (adjudication_id, self.engagement_id)).fetchone()
        if row is None:
            return False
        material = {
            "engagement_id": row["engagement_id"], "hypothesis_key": row["hypothesis_key"],
            "asset": row["asset"], "verdict": row["verdict"], "reason": row["reason"],
            "proposed_by": row["proposed_by"],
            "proposer_session_id": row["proposer_session_id"],
            "proposer_task_id": row["proposer_task_id"],
            "proposer_provider": row["proposer_provider"],
            "proposer_model": row["proposer_model"],
            "corroborated_by": row["corroborated_by"],
            "corroborator_session_id": row["corroborator_session_id"],
            "corroborator_task_id": row["corroborator_task_id"],
            "corroborator_provider": row["corroborator_provider"],
            "corroborator_model": row["corroborator_model"],
            "independent": bool(row["independent"]),
            "evidence_verified": bool(row["evidence_verified"]),
            "evidence_refs": json.loads(row["evidence_refs_json"]),
            "provenance": json.loads(row["provenance_json"]),
            "created_at": row["created_at"],
        }
        return integrity_hash(material) == row["integrity_hash"]
