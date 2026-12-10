"""Engagement-scoped artifact catalogue over the existing Evidence Vault.

What this is not: a second evidence store. Bytes live in ``core.evidence.EvidenceVault``
exactly as before, content-addressed and hashed there, and ``evidence.sha256`` stays the only
integrity record. This module stores *metadata about* those bytes -- category, provenance,
collection state -- plus the relationships the single ``evidence.finding_id`` column cannot
express, and it reads digests back from ``evidence`` rather than keeping its own copy.

Every read filters on ``engagement_id``; every write runs inside ``BEGIN IMMEDIATE`` and the
database refuses a cross-engagement link even if a caller gets the Python checks wrong
(migration 018 triggers). Registering an artifact can never widen scope, change
authorization, or promote anything to validated: it records what exists.
"""
from __future__ import annotations

import json

from core.artifacts import model
from core.artifacts.model import ArtifactError
from core.redaction import redact, redact_value
from core.store import immediate_transaction, new_id, utc_now

#: Columns read back for an artifact, joined to the vault's integrity record. ``sha256``,
#: ``local_path`` and ``encryption_algorithm`` come from ``evidence`` on every read: the
#: catalogue never stores its own copy, so it cannot disagree with the vault.
_SELECT = """
SELECT a.*, e.sha256 AS sha256, e.local_path AS local_path,
       e.encryption_algorithm AS encryption_algorithm, e.redacted AS evidence_redacted,
       e.evidence_type AS evidence_type, e.captured_by AS captured_by
  FROM artifacts a LEFT JOIN evidence e ON e.evidence_id = a.evidence_id
"""


class ArtifactStore:
    def __init__(self, connection, engagement_id: str, *, vault=None):
        self.connection = connection
        self.engagement_id = engagement_id
        #: Optional :class:`core.evidence.EvidenceVault`, required only for integrity
        #: verification and export. The catalogue itself never needs the bytes.
        self.vault = vault

    # -- internals -------------------------------------------------------------------------
    def _immediate(self):
        return immediate_transaction(self.connection)

    def _require_engagement(self) -> None:
        row = self.connection.execute(
            "SELECT 1 FROM engagements WHERE engagement_id=?", (self.engagement_id,)).fetchone()
        if row is None:
            raise ArtifactError("Unknown engagement: " + str(self.engagement_id))

    def _evidence_row(self, evidence_id: str):
        row = self.connection.execute(
            "SELECT evidence_id,engagement_id,sha256 FROM evidence WHERE evidence_id=?",
            (evidence_id,)).fetchone()
        if row is None:
            raise ArtifactError("Unknown evidence reference: " + str(evidence_id))
        if row["engagement_id"] != self.engagement_id:
            raise ArtifactError("Evidence belongs to a different engagement: " + str(evidence_id))
        return row

    def _own_artifact(self, artifact_id: str):
        row = self.connection.execute(
            "SELECT * FROM artifacts WHERE artifact_id=? AND engagement_id=?",
            (artifact_id, self.engagement_id)).fetchone()
        if row is None:
            raise ArtifactError("Unknown artifact in this engagement: " + str(artifact_id))
        return row

    # -- registration ----------------------------------------------------------------------
    def register(self, *, category: str, artifact_type: str, display_name: str,
                 collection_status: str, evidence_id: str | None = None,
                 description: str | None = None, original_filename: str | None = None,
                 media_type: str | None = None, execution_id: str | None = None,
                 task_id: str | None = None, parent_artifact_id: str | None = None,
                 derived_from_artifact_id: str | None = None, source_agent: str | None = None,
                 source_tool: str | None = None, provenance: dict | None = None,
                 captured_at: str | None = None, finding_id: str | None = None,
                 finding_role: str = "supporting", linked_by: str | None = None) -> dict:
        """Catalogue one artifact. ``finding_id`` additionally links it, in the same transaction.

        ``collection_status`` must agree with whether ``evidence_id`` is supplied: a state that
        claims stored bytes needs them, and one that claims none must not name any. That is the
        check which stops a drafted request being catalogued as collected proof.
        """
        self._require_engagement()
        model.validate_category(category)
        model.validate_collection_status(collection_status)
        model.validate_display_name(display_name)
        if not isinstance(artifact_type, str) or not artifact_type.strip():
            raise ArtifactError("artifact_type is required")
        if collection_status == model.VALIDATED:
            # Checked before the evidence-consistency rule so the caller is told *why* this
            # state is not theirs to set, rather than how to satisfy its byte requirement.
            raise ArtifactError("collection_status=validated is set by the validation path when a "
                                "record verifies these bytes; register as collected instead")
        problem = model.consistency_error(collection_status, evidence_id)
        if problem:
            raise ArtifactError(problem)
        if collection_status == model.REDACTED_COPY and not derived_from_artifact_id:
            raise ArtifactError("A redacted_copy must name the original it was derived from, so "
                                "the sanitized derivative keeps its provenance")
        # Provenance is free-form caller data and reaches manifests and reports, so it is
        # redacted on the way in rather than hoping every producer remembered to.
        provenance = redact_value(dict(provenance or {}))

        artifact_id = new_id("artifact")
        now = utc_now()
        with self._immediate():
            if evidence_id is not None:
                self._evidence_row(evidence_id)
            if parent_artifact_id is not None:
                self._own_artifact(parent_artifact_id)
            if derived_from_artifact_id is not None:
                original = self._own_artifact(derived_from_artifact_id)
                if original["collection_status"] == model.REDACTED_COPY:
                    raise ArtifactError("A redacted_copy must derive from an original artifact, "
                                        "not from another redacted copy")
            self.connection.execute(
                """INSERT INTO artifacts(artifact_id,engagement_id,evidence_id,category,
                   artifact_type,display_name,original_filename,media_type,description,
                   collection_status,execution_id,task_id,parent_artifact_id,
                   derived_from_artifact_id,source_agent,source_tool,provenance_json,
                   captured_at,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (artifact_id, self.engagement_id, evidence_id, category, artifact_type.strip(),
                 display_name, original_filename, media_type, description, collection_status,
                 execution_id, task_id, parent_artifact_id, derived_from_artifact_id,
                 source_agent, source_tool, json.dumps(provenance, sort_keys=True, default=str),
                 captured_at, now, now))
            if finding_id is not None:
                self._link_finding(artifact_id, finding_id, finding_role,
                                   linked_by or source_agent or "artifact-store", None)
        return self.get(artifact_id)

    def register_capture(self, vault, *, category: str, artifact_type: str, filename: str,
                         content: bytes, captured_by: str, display_name: str | None = None,
                         redacted: bool = False, execution_id: str | None = None,
                         task_id: str | None = None, collection_status: str = model.COLLECTED,
                         **metadata) -> dict:
        """Capture bytes into the vault and catalogue them in one step.

        The vault write happens first and is not rolled back by a later metadata failure: a
        content-addressed artifact that exists on disk with a recorded digest is not garbage,
        and silently deleting captured evidence because its *description* was malformed would
        be the worse outcome. The orphan is visible to ``backfill_from_evidence``.
        """
        if collection_status not in (model.COLLECTED, model.GENERATED, model.REDACTED_COPY):
            raise ArtifactError("register_capture stores bytes, so collection_status must be "
                                "collected, generated or redacted_copy")
        saved = vault.capture(self.engagement_id, artifact_type, filename, content, captured_by,
                              redacted=redacted, execution_id=execution_id, task_id=task_id)
        return self.register(
            category=category, artifact_type=artifact_type,
            display_name=display_name or filename, collection_status=collection_status,
            evidence_id=saved["evidence_id"], original_filename=filename,
            execution_id=execution_id, task_id=task_id, source_agent=captured_by,
            captured_at=metadata.pop("captured_at", utc_now()), **metadata)

    def register_missing(self, *, category: str, artifact_type: str, display_name: str,
                         description: str, finding_id: str | None = None,
                         requested_by: str = "evidence-contract") -> dict:
        """Record that a required artifact has not been collected. An honest gap, not a file."""
        return self.register(
            category=category, artifact_type=artifact_type, display_name=display_name,
            collection_status=model.MISSING, description=description, finding_id=finding_id,
            finding_role="required", source_agent=requested_by, linked_by=requested_by)

    def register_proposed(self, *, category: str, artifact_type: str, display_name: str,
                          description: str, finding_id: str | None = None,
                          proposed_by: str = "planner") -> dict:
        """Record a drafted-but-unexecuted artifact (a request template, a reproduction plan)."""
        return self.register(
            category=category, artifact_type=artifact_type, display_name=display_name,
            collection_status=model.PROPOSED_NOT_EXECUTED, description=description,
            finding_id=finding_id, finding_role="context", source_agent=proposed_by,
            linked_by=proposed_by)

    def mark_validated(self, artifact_id: str, record_id: str, *, role: str = "evidence") -> dict:
        """Promote a collected artifact to ``validated`` because a record verified these bytes.

        Only a record whose own ``evidence_verified`` flag is set may do this: that flag means
        the validation engine resolved the artifact from the vault and re-hashed it itself. A
        record computed on data embedded in a request cannot mark anything validated.
        """
        with self._immediate():
            artifact = self._own_artifact(artifact_id)
            record = self.connection.execute(
                "SELECT record_id,evidence_verified FROM validation_records "
                "WHERE record_id=? AND engagement_id=?",
                (record_id, self.engagement_id)).fetchone()
            if record is None:
                raise ArtifactError("Unknown validation record in this engagement: " + str(record_id))
            if not record["evidence_verified"]:
                raise ArtifactError("A validation record that did not verify vault evidence cannot "
                                    "mark an artifact validated")
            if artifact["collection_status"] not in (model.COLLECTED, model.VALIDATED):
                raise ArtifactError("Only a collected artifact can become validated (is: "
                                    + artifact["collection_status"] + ")")
            self.connection.execute(
                "INSERT OR IGNORE INTO artifact_validation_records"
                "(artifact_id,record_id,engagement_id,role,created_at) VALUES(?,?,?,?,?)",
                (artifact_id, record_id, self.engagement_id, role, utc_now()))
            self.connection.execute(
                "UPDATE artifacts SET collection_status=?,updated_at=? WHERE artifact_id=?",
                (model.VALIDATED, utc_now(), artifact_id))
        return self.get(artifact_id)

    # -- associations ----------------------------------------------------------------------
    def _link_finding(self, artifact_id, finding_id, role, linked_by, justification):
        model.validate_role(role)
        finding = self.connection.execute(
            "SELECT engagement_id FROM findings WHERE finding_id=?", (finding_id,)).fetchone()
        if finding is None:
            raise ArtifactError("Unknown finding: " + str(finding_id))
        if finding["engagement_id"] != self.engagement_id:
            raise ArtifactError("Finding belongs to a different engagement: " + str(finding_id))
        self.connection.execute(
            """INSERT INTO artifact_findings(artifact_id,finding_id,engagement_id,role,
               justification,linked_by,created_at) VALUES(?,?,?,?,?,?,?)
               ON CONFLICT(artifact_id,finding_id) DO UPDATE SET
               role=excluded.role,justification=COALESCE(excluded.justification,justification)""",
            (artifact_id, finding_id, self.engagement_id, role, justification,
             str(linked_by), utc_now()))

    def associate_with_finding(self, artifact_id: str, finding_id: str, *,
                               role: str = "supporting", linked_by: str = "operator",
                               justification: str | None = None) -> None:
        """Link an artifact to a finding. The same artifact may support several findings."""
        with self._immediate():
            self._own_artifact(artifact_id)
            self._link_finding(artifact_id, finding_id, role, linked_by, justification)

    def associate_with_execution(self, artifact_id: str, execution_id: str,
                                 *, task_id: str | None = None) -> None:
        """Attach an artifact to the execution that produced it."""
        with self._immediate():
            self._own_artifact(artifact_id)
            execution = self.connection.execute(
                "SELECT engagement_id,task_id FROM executions WHERE execution_id=?",
                (execution_id,)).fetchone()
            if execution is None:
                raise ArtifactError("Unknown execution: " + str(execution_id))
            if execution["engagement_id"] != self.engagement_id:
                raise ArtifactError("Execution belongs to a different engagement: " + str(execution_id))
            self.connection.execute(
                "UPDATE artifacts SET execution_id=?,task_id=COALESCE(?,?,task_id),updated_at=? "
                "WHERE artifact_id=? AND engagement_id=?",
                (execution_id, task_id, execution["task_id"], utc_now(), artifact_id,
                 self.engagement_id))

    def relate(self, artifact_id: str, related_artifact_id: str, relationship: str) -> None:
        """Record a typed artifact-to-artifact relationship (``response_to``, ``screenshot_of``)."""
        if not isinstance(relationship, str) or not relationship.strip():
            raise ArtifactError("A relationship label is required")
        with self._immediate():
            self._own_artifact(artifact_id)
            self._own_artifact(related_artifact_id)
            if artifact_id == related_artifact_id:
                raise ArtifactError("An artifact cannot be related to itself")
            self.connection.execute(
                "INSERT OR IGNORE INTO artifact_relationships"
                "(artifact_id,related_artifact_id,engagement_id,relationship,created_at) "
                "VALUES(?,?,?,?,?)",
                (artifact_id, related_artifact_id, self.engagement_id, relationship.strip(),
                 utc_now()))

    def link_validation_record(self, artifact_id: str, record_id: str, *,
                               role: str = "evidence") -> None:
        with self._immediate():
            self._own_artifact(artifact_id)
            record = self.connection.execute(
                "SELECT 1 FROM validation_records WHERE record_id=? AND engagement_id=?",
                (record_id, self.engagement_id)).fetchone()
            if record is None:
                raise ArtifactError("Unknown validation record in this engagement: " + str(record_id))
            self.connection.execute(
                "INSERT OR IGNORE INTO artifact_validation_records"
                "(artifact_id,record_id,engagement_id,role,created_at) VALUES(?,?,?,?,?)",
                (artifact_id, record_id, self.engagement_id, role, utc_now()))

    # -- retrieval -------------------------------------------------------------------------
    def get(self, artifact_id: str) -> dict:
        row = self.connection.execute(
            _SELECT + " WHERE a.artifact_id=? AND a.engagement_id=?",
            (artifact_id, self.engagement_id)).fetchone()
        if row is None:
            raise ArtifactError("Unknown artifact in this engagement: " + str(artifact_id))
        return self._as_dict(row)

    def by_engagement(self, *, category: str | None = None,
                      collection_status: str | None = None, limit: int = 2000) -> list[dict]:
        clauses, params = ["a.engagement_id=?"], [self.engagement_id]
        if category is not None:
            clauses.append("a.category=?")
            params.append(model.validate_category(category))
        if collection_status is not None:
            clauses.append("a.collection_status=?")
            params.append(model.validate_collection_status(collection_status))
        rows = self.connection.execute(
            _SELECT + " WHERE " + " AND ".join(clauses)
            + " ORDER BY a.category,a.created_at,a.display_name,a.artifact_id LIMIT ?",
            (*params, int(limit))).fetchall()
        return [self._as_dict(row) for row in rows]

    def by_category(self, category: str, **kwargs) -> list[dict]:
        return self.by_engagement(category=category, **kwargs)

    def by_finding(self, finding_id: str, *, role: str | None = None) -> list[dict]:
        clauses = ["f.finding_id=?", "a.engagement_id=?"]
        params: list = [finding_id, self.engagement_id]
        if role is not None:
            clauses.append("f.role=?")
            params.append(model.validate_role(role))
        rows = self.connection.execute(
            _SELECT + " JOIN artifact_findings f ON f.artifact_id = a.artifact_id"
            + " WHERE " + " AND ".join(clauses) + " ORDER BY a.category,a.created_at,a.display_name,a.artifact_id",
            params).fetchall()
        return [{**self._as_dict(row), "finding_id": finding_id} for row in rows]

    def by_execution(self, execution_id: str) -> list[dict]:
        rows = self.connection.execute(
            _SELECT + " WHERE a.execution_id=? AND a.engagement_id=? ORDER BY a.created_at",
            (execution_id, self.engagement_id)).fetchall()
        return [self._as_dict(row) for row in rows]

    def by_task(self, task_id: str) -> list[dict]:
        rows = self.connection.execute(
            _SELECT + " WHERE a.task_id=? AND a.engagement_id=? ORDER BY a.created_at",
            (task_id, self.engagement_id)).fetchall()
        return [self._as_dict(row) for row in rows]

    def by_evidence(self, evidence_id: str) -> dict | None:
        row = self.connection.execute(
            _SELECT + " WHERE a.evidence_id=? AND a.engagement_id=?",
            (evidence_id, self.engagement_id)).fetchone()
        return self._as_dict(row) if row else None

    def findings_for(self, artifact_id: str) -> list[dict]:
        self._own_artifact(artifact_id)
        rows = self.connection.execute(
            "SELECT finding_id,role,justification,linked_by,created_at FROM artifact_findings "
            "WHERE artifact_id=? AND engagement_id=? ORDER BY created_at,finding_id",
            (artifact_id, self.engagement_id)).fetchall()
        return [dict(row) for row in rows]

    def relationships(self, artifact_id: str) -> dict:
        """Every link this artifact has: parentage, derivation, findings, records and peers."""
        artifact = self._own_artifact(artifact_id)
        outgoing = self.connection.execute(
            "SELECT related_artifact_id,relationship FROM artifact_relationships "
            "WHERE artifact_id=? AND engagement_id=? ORDER BY relationship,related_artifact_id",
            (artifact_id, self.engagement_id)).fetchall()
        incoming = self.connection.execute(
            "SELECT artifact_id,relationship FROM artifact_relationships "
            "WHERE related_artifact_id=? AND engagement_id=? ORDER BY relationship,artifact_id",
            (artifact_id, self.engagement_id)).fetchall()
        children = self.connection.execute(
            "SELECT artifact_id FROM artifacts WHERE parent_artifact_id=? AND engagement_id=? "
            "ORDER BY created_at", (artifact_id, self.engagement_id)).fetchall()
        derivatives = self.connection.execute(
            "SELECT artifact_id FROM artifacts WHERE derived_from_artifact_id=? AND engagement_id=? "
            "ORDER BY created_at", (artifact_id, self.engagement_id)).fetchall()
        records = self.connection.execute(
            "SELECT record_id,role FROM artifact_validation_records WHERE artifact_id=? "
            "AND engagement_id=? ORDER BY record_id", (artifact_id, self.engagement_id)).fetchall()
        return {
            "artifact_id": artifact_id,
            "engagement_id": self.engagement_id,
            "parent_artifact_id": artifact["parent_artifact_id"],
            "derived_from_artifact_id": artifact["derived_from_artifact_id"],
            "execution_id": artifact["execution_id"],
            "task_id": artifact["task_id"],
            "findings": self.findings_for(artifact_id),
            "validation_records": [dict(row) for row in records],
            "child_artifacts": [row["artifact_id"] for row in children],
            "redacted_derivatives": [row["artifact_id"] for row in derivatives],
            "related": [{"artifact_id": row["related_artifact_id"],
                         "relationship": row["relationship"]} for row in outgoing],
            "referenced_by": [{"artifact_id": row["artifact_id"],
                               "relationship": row["relationship"]} for row in incoming],
        }

    # -- integrity -------------------------------------------------------------------------
    def verify(self, artifact_id: str) -> dict:
        """Re-verify an artifact's bytes through the vault. Never recomputes a second digest."""
        artifact = self.get(artifact_id)
        if artifact["evidence_id"] is None:
            return {"artifact_id": artifact_id, "verifiable": False,
                    "collection_status": artifact["collection_status"],
                    "reason": "no stored bytes for collection_status="
                              + artifact["collection_status"]}
        if self.vault is None:
            return {"artifact_id": artifact_id, "verifiable": False,
                    "reason": "an EvidenceVault is required to verify stored bytes"}
        from core.evidence import EvidenceError
        try:
            integrity = self.vault.verify(artifact["evidence_id"])
        except (EvidenceError, OSError) as exc:
            return {"artifact_id": artifact_id, "verifiable": True, "valid": False,
                    "evidence_id": artifact["evidence_id"], "error": str(exc)[:200]}
        return {"artifact_id": artifact_id, "verifiable": True, **integrity}

    def verify_all(self, *, finding_id: str | None = None) -> dict:
        artifacts = (self.by_finding(finding_id) if finding_id is not None
                     else self.by_engagement())
        results = [self.verify(item["artifact_id"]) for item in artifacts]
        checked = [r for r in results if r.get("verifiable")]
        return {
            "engagement_id": self.engagement_id, "finding_id": finding_id,
            "artifacts": len(artifacts), "verified": sum(1 for r in checked if r.get("valid")),
            "failed": [r for r in checked if not r.get("valid")],
            "unverifiable": [r for r in results if not r.get("verifiable")],
            "all_stored_artifacts_valid": all(r.get("valid") for r in checked) if checked else True,
        }

    # -- gaps ------------------------------------------------------------------------------
    def missing_for_finding(self, finding_id: str) -> dict:
        """What a finding's evidence is missing: recorded gaps plus unmet contract requirements.

        Two sources, deliberately kept apart. ``recorded`` is what somebody explicitly booked
        as ``missing``. ``unmet_requirements`` is computed from
        ``core.evidence_contracts.CLASS_REQUIREMENTS`` against the artifact types actually
        present in a substantiating state, so a finding whose only "evidence" is a generated
        script or a drafted request is reported as lacking that artifact type, not as covered.
        """
        from core.evidence_contracts import CLASS_REQUIREMENTS
        finding = self.connection.execute(
            "SELECT finding_id,engagement_id FROM findings WHERE finding_id=?",
            (finding_id,)).fetchone()
        if finding is None or finding["engagement_id"] != self.engagement_id:
            raise ArtifactError("Unknown finding in this engagement: " + str(finding_id))
        artifacts = self.by_finding(finding_id)
        # A gap's description is free text written by whoever booked it, and this report is
        # embedded in finding manifests and reports, so it is redacted here rather than at
        # each consumer: a note saying "reproduce with Authorization: Bearer <token>" must not
        # leak the token because it travelled through a *gap* rather than through evidence.
        recorded = [{"artifact_id": a["artifact_id"], "artifact_type": a["artifact_type"],
                     "display_name": a["display_name"], "description": redact(a["description"])
                     if isinstance(a["description"], str) else a["description"]}
                    for a in artifacts if a["collection_status"] == model.MISSING]
        proposed = [{"artifact_id": a["artifact_id"], "artifact_type": a["artifact_type"],
                     "display_name": a["display_name"]}
                    for a in artifacts if a["collection_status"] == model.PROPOSED_NOT_EXECUTED]
        substantiating = {a["artifact_type"] for a in artifacts
                          if a["collection_status"] in model.SUBSTANTIATING_STATES}
        vclass = self._validated_class(finding_id)
        required = CLASS_REQUIREMENTS.get(str(vclass or "").lower(), set())
        return {
            "finding_id": finding_id, "vulnerability_class": vclass,
            "recorded_missing": recorded, "proposed_not_executed": proposed,
            "present_artifact_types": sorted(substantiating),
            "unmet_requirements": sorted(required - substantiating),
            "evidence_complete": not recorded and not (required - substantiating),
            "note": "A proposed or generated artifact never satisfies an evidence requirement.",
        }

    def _validated_class(self, finding_id: str):
        row = self.connection.execute(
            "SELECT vulnerability_class FROM validation_records WHERE finding_id=? "
            "AND engagement_id=? ORDER BY created_at DESC,rowid DESC LIMIT 1",
            (finding_id, self.engagement_id)).fetchone()
        return row["vulnerability_class"] if row else None

    # -- registration from the vault -------------------------------------------------------
    #: ``evidence.evidence_type`` -> artifact category. A guess about *filing* only; collection
    #: state is never guessed, because the bytes demonstrably exist in the vault.
    EVIDENCE_TYPE_CATEGORIES = {
        "http_request": "http_request", "http_response": "http_response",
        "screenshot": "screenshot", "source_excerpt": "source_code",
        "call_graph": "source_code", "scanner_output": "scanner_import",
        "tool_output": "tool_output", "har": "har", "browser_capture": "browser_capture",
        "reproduction_notes": "supporting", "authentication_evidence": "authentication_evidence",
        "authorization_comparison": "authorization_comparison",
    }

    def _catalogue(self, rows, *, source: str, description: str) -> dict:
        """Register an artifact for each vault evidence row that has none yet.

        This is the single place that turns stored evidence into a catalogue entry, so the two
        can never disagree about what exists, and running it twice adds nothing: the query
        already excludes evidence an artifact points at, and a unique index makes a double
        registration an error rather than a duplicate.
        """
        created = []
        for row in rows:
            name = str(row["local_path"]).rsplit("/", 1)[-1]
            try:
                model.validate_display_name(name)
            except ArtifactError:
                name = "evidence-" + str(row["evidence_id"])[-16:]
            artifact = self.register(
                category=self.EVIDENCE_TYPE_CATEGORIES.get(row["evidence_type"], "supporting"),
                artifact_type=row["evidence_type"], display_name=name,
                collection_status=model.COLLECTED, evidence_id=row["evidence_id"],
                description=description, execution_id=row["execution_id"],
                task_id=row["task_id"], source_agent=row["captured_by"],
                captured_at=row["captured_at"], provenance={"catalogued_by": source})
            if row["finding_id"]:
                self.associate_with_finding(
                    artifact["artifact_id"], row["finding_id"], linked_by=source,
                    justification="Existing evidence.finding_id link.")
            created.append(artifact["artifact_id"])
        return {"engagement_id": self.engagement_id, "catalogued": len(created),
                "artifact_ids": created}

    _UNCATALOGUED = (" AND evidence_id NOT IN (SELECT evidence_id FROM artifacts "
                     "WHERE engagement_id=? AND evidence_id IS NOT NULL)")
    _EVIDENCE_COLUMNS = ("SELECT evidence_id,evidence_type,local_path,finding_id,execution_id,"
                         "task_id,captured_at,captured_by,redacted FROM evidence ")

    def catalogue_execution(self, execution_id: str, *,
                            source: str = "pipeline") -> dict:
        """Register artifacts for everything one execution captured. Idempotent.

        Called straight after an execution's evidence is captured, this is the "artifact
        registration" step of the assessment flow: the broker and the vault keep their existing
        responsibilities, and the catalogue records what they produced.
        """
        rows = self.connection.execute(
            self._EVIDENCE_COLUMNS + "WHERE engagement_id=? AND execution_id=?"
            + self._UNCATALOGUED + " ORDER BY captured_at,evidence_id",
            (self.engagement_id, execution_id, self.engagement_id)).fetchall()
        return self._catalogue(rows, source=source,
                               description="Captured by execution " + str(execution_id) + ".")

    def catalogue_task(self, task_id: str, *, source: str = "pipeline") -> dict:
        rows = self.connection.execute(
            self._EVIDENCE_COLUMNS + "WHERE engagement_id=? AND task_id=?"
            + self._UNCATALOGUED + " ORDER BY captured_at,evidence_id",
            (self.engagement_id, task_id, self.engagement_id)).fetchall()
        return self._catalogue(rows, source=source,
                               description="Captured by task " + str(task_id) + ".")

    def catalogue_evidence(self, evidence_ids, *, source: str = "pipeline") -> dict:
        """Register artifacts for named evidence references, skipping any already catalogued."""
        refs = [ref for ref in dict.fromkeys(evidence_ids or []) if isinstance(ref, str)]
        if not refs:
            return {"engagement_id": self.engagement_id, "catalogued": 0, "artifact_ids": []}
        placeholders = ",".join("?" for _ in refs)
        rows = self.connection.execute(
            self._EVIDENCE_COLUMNS + "WHERE engagement_id=? AND evidence_id IN ("
            + placeholders + ")" + self._UNCATALOGUED + " ORDER BY captured_at,evidence_id",
            (self.engagement_id, *refs, self.engagement_id)).fetchall()
        return self._catalogue(rows, source=source, description="Captured evidence.")

    def backfill_from_evidence(self, *, captured_by: str = "artifact-backfill") -> dict:
        """Catalogue every vault artifact that has no catalogue entry yet.

        Used once per pre-existing engagement after migration 018, and as a safety net for
        evidence captured outside a known execution. Historical rows keep their ids, paths and
        digests; each simply gains an artifact that points at it. Nothing is rewritten.
        """
        rows = self.connection.execute(
            self._EVIDENCE_COLUMNS + "WHERE engagement_id=?" + self._UNCATALOGUED
            + " ORDER BY captured_at,evidence_id",
            (self.engagement_id, self.engagement_id)).fetchall()
        return self._catalogue(rows, source=captured_by,
                               description="Catalogued from pre-existing vault evidence.")

    # -- serialization ---------------------------------------------------------------------
    def _as_dict(self, row) -> dict:
        findings = [r["finding_id"] for r in self.connection.execute(
            "SELECT finding_id FROM artifact_findings WHERE artifact_id=? ORDER BY finding_id",
            (row["artifact_id"],)).fetchall()]
        return {
            "artifact_id": row["artifact_id"], "engagement_id": row["engagement_id"],
            "evidence_id": row["evidence_id"], "category": row["category"],
            "artifact_type": row["artifact_type"], "display_name": row["display_name"],
            "original_filename": row["original_filename"], "media_type": row["media_type"],
            "description": row["description"], "collection_status": row["collection_status"],
            "execution_id": row["execution_id"], "task_id": row["task_id"],
            "parent_artifact_id": row["parent_artifact_id"],
            "derived_from_artifact_id": row["derived_from_artifact_id"],
            "source_agent": row["source_agent"], "source_tool": row["source_tool"],
            "provenance": json.loads(row["provenance_json"]),
            "captured_at": row["captured_at"], "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            # From the vault, on every read -- the catalogue keeps no digest of its own.
            "sha256": row["sha256"], "local_path": row["local_path"],
            "encryption_algorithm": row["encryption_algorithm"] or "none",
            "redacted": bool(row["evidence_redacted"]) if row["evidence_id"] else False,
            "finding_ids": findings,
            "logical_path": self._logical_path(row, findings),
        }

    @staticmethod
    def _logical_path(row, findings) -> str | None:
        """The derived primary path, or None when the artifact's origin cannot place it yet.

        A reproduction artifact needs the finding it reproduces. One registered before that
        link exists has no logical home yet, and saying so is better than inventing a path.
        """
        try:
            return model.logical_path(
                row["category"], engagement_id=row["engagement_id"],
                display_name=row["display_name"], finding_id=findings[0] if findings else None,
                execution_id=row["execution_id"])
        except ArtifactError:
            return None
