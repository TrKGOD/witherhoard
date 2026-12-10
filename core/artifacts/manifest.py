"""Derived, machine-readable manifests for engagements, findings and packages.

A manifest is a *projection* of persisted state, never a record in its own right. Every call
rebuilds it from ``artifacts``, ``artifact_findings``, ``evidence`` and ``validation_records``,
so regenerating one after the database changes produces the new truth rather than reconciling
two copies of the old one. Nothing here writes to those tables.

Three properties the manifests must have, and that the tests pin:

* **Collection state is never flattened.** ``collected``, ``proposed_not_executed``,
  ``missing``, ``redacted_copy``, ``generated`` and ``validated`` each appear as themselves,
  and the summary counts them separately. A generated reproduction script is listed as
  ``generated`` and the manifest states, in the document, that this is not evidence the
  vulnerability was reproduced.
* **Integrity is reported, not asserted.** With a vault, each stored artifact's SHA-256 is
  re-verified and the result recorded per artifact. Without one, the manifest says the
  verification did not run instead of implying it passed.
* **No secrets.** Every free-form field goes through :mod:`core.redaction` on the way out, and
  the engagement's ``authorization_reference`` is never included.
"""
from __future__ import annotations

import json

from core.artifacts import model
from core.artifacts.model import ArtifactError
from core.redaction import redact, redact_value
from core.store import utc_now

MANIFEST_VERSION = "1.0"

#: The warning every manifest carries. Written once so it cannot drift between documents.
GENERATED_NOTE = ("A `generated` artifact was produced by this framework. Generation is not "
                  "execution: a generated reproduction script is never evidence that the "
                  "vulnerability was reproduced.")
INTEGRITY_NOTE = ("`integrity_verified` is the result of re-hashing the stored bytes through the "
                  "Evidence Vault at manifest time. `null` means verification did not run.")


def _text(value):
    return redact(value) if isinstance(value, str) else value


def artifact_entry(artifact: dict, *, integrity=None, finding_id: str | None = None) -> dict:
    """One artifact as it appears in a manifest: a stable reference, never a copy of bytes."""
    entry = {
        "artifact_id": artifact["artifact_id"],
        "evidence_id": artifact["evidence_id"],
        "category": artifact["category"],
        "artifact_type": artifact["artifact_type"],
        # A display name is usually a filename, but it is operator-supplied free text, so it
        # gets the same treatment as a description: nothing reaches a manifest unfiltered.
        "display_name": _text(artifact["display_name"]),
        "description": _text(artifact.get("description")),
        "collection_status": artifact["collection_status"],
        "substantiating": artifact["collection_status"] in model.SUBSTANTIATING_STATES,
        "media_type": artifact.get("media_type"),
        "sha256": artifact.get("sha256"),
        "encryption_algorithm": artifact.get("encryption_algorithm", "none"),
        "redacted": bool(artifact.get("redacted")),
        "derived_from_artifact_id": artifact.get("derived_from_artifact_id"),
        "parent_artifact_id": artifact.get("parent_artifact_id"),
        "execution_id": artifact.get("execution_id"),
        "task_id": artifact.get("task_id"),
        "source_agent": artifact.get("source_agent"),
        "source_tool": artifact.get("source_tool"),
        "captured_at": artifact.get("captured_at"),
        "provenance": redact_value(artifact.get("provenance") or {}),
        "logical_path": artifact.get("logical_path"),
        "integrity_verified": integrity,
    }
    if finding_id:
        entry["finding_logical_path"] = model.finding_evidence_path(
            artifact["category"], engagement_id=artifact["engagement_id"],
            finding_id=finding_id, display_name=artifact["display_name"])
    return entry


def _integrity_map(store, artifacts) -> dict:
    """artifact_id -> True / False / None (not checked). One vault read per stored artifact."""
    result = {}
    for artifact in artifacts:
        if artifact["evidence_id"] is None or store.vault is None:
            result[artifact["artifact_id"]] = None
            continue
        outcome = store.verify(artifact["artifact_id"])
        result[artifact["artifact_id"]] = bool(outcome.get("valid")) if outcome.get("verifiable") else None
    return result


def _counts(artifacts) -> dict:
    counts = {state: 0 for state in model.COLLECTION_STATES}
    for artifact in artifacts:
        counts[artifact["collection_status"]] += 1
    return counts


def _by_category(artifacts, integrity, *, finding_id=None) -> dict:
    grouped: dict = {}
    for artifact in artifacts:
        grouped.setdefault(artifact["category"], []).append(
            artifact_entry(artifact, integrity=integrity.get(artifact["artifact_id"]),
                           finding_id=finding_id))
    return {category: grouped[category] for category in sorted(grouped)}


def engagement_manifest(store, *, include_findings: bool = True) -> dict:
    """The engagement's whole artifact inventory, grouped by category.

    ``store`` is a :class:`core.artifacts.store.ArtifactStore`; give it a vault to have the
    integrity column filled in.
    """
    row = store.connection.execute(
        "SELECT engagement_id,status FROM engagements WHERE engagement_id=?",
        (store.engagement_id,)).fetchone()
    if row is None:
        raise ArtifactError("Unknown engagement: " + str(store.engagement_id))
    artifacts = store.by_engagement()
    integrity = _integrity_map(store, artifacts)
    manifest = {
        "manifest_version": MANIFEST_VERSION,
        "manifest_type": "engagement",
        "engagement_id": store.engagement_id,
        "engagement_status": row["status"],
        "logical_root": model.engagement_root(store.engagement_id),
        "generated_at": utc_now(),
        "artifact_count": len(artifacts),
        "collection_status_counts": _counts(artifacts),
        "artifacts_by_category": _by_category(artifacts, integrity),
        "integrity": {
            "checked": sum(1 for value in integrity.values() if value is not None),
            "failed": sorted(aid for aid, value in integrity.items() if value is False),
            "not_checked": sorted(aid for aid, value in integrity.items() if value is None),
            "note": INTEGRITY_NOTE,
        },
        "notes": [GENERATED_NOTE,
                  "Derived from persisted records on every call; this document is not a source "
                  "of truth and may be regenerated at any time.",
                  "Artifact bytes are stored once in the content-addressed Evidence Vault. A "
                  "logical path says where an artifact belongs, not where a second copy lives."],
    }
    if include_findings:
        findings = store.connection.execute(
            "SELECT finding_id,status,severity,title FROM findings WHERE engagement_id=? "
            "ORDER BY finding_id", (store.engagement_id,)).fetchall()
        manifest["findings"] = [{
            "finding_id": finding["finding_id"], "status": finding["status"],
            "severity": finding["severity"], "title": _text(finding["title"]),
            "artifact_count": len(store.by_finding(finding["finding_id"])),
            "logical_path": (model.engagement_root(store.engagement_id) + "/findings/"
                             + finding["finding_id"]),
        } for finding in findings]
    return manifest


def finding_manifest(store, finding_id: str) -> dict:
    """One finding's evidence package: artifacts, integrity, validation history and gaps."""
    finding = store.connection.execute(
        "SELECT * FROM findings WHERE finding_id=? AND engagement_id=?",
        (finding_id, store.engagement_id)).fetchone()
    if finding is None:
        raise ArtifactError("Unknown finding in this engagement: " + str(finding_id))
    artifacts = store.by_finding(finding_id)
    integrity = _integrity_map(store, artifacts)
    records = store.connection.execute(
        "SELECT record_id,disposition,oracle,vulnerability_class,validator_id,evidence_verified,"
        "integrity_hash,created_at FROM validation_records WHERE finding_id=? AND engagement_id=? "
        "ORDER BY created_at,rowid", (finding_id, store.engagement_id)).fetchall()
    gaps = store.missing_for_finding(finding_id)
    roles = {row["artifact_id"]: row["role"] for row in store.connection.execute(
        "SELECT artifact_id,role FROM artifact_findings WHERE finding_id=? AND engagement_id=?",
        (finding_id, store.engagement_id)).fetchall()}
    return {
        "manifest_version": MANIFEST_VERSION,
        "manifest_type": "finding",
        "engagement_id": store.engagement_id,
        "finding_id": finding_id,
        "title": _text(finding["title"]),
        "status": finding["status"],
        "severity": finding["severity"],
        "asset": _text(finding["asset"]),
        "method": finding["method"],
        "parameter": finding["parameter"],
        "preconditions": redact_value(json.loads(finding["preconditions_json"] or "[]")),
        "proposed_by": finding["proposed_by"],
        "validated_by": finding["validated_by"],
        "logical_path": (model.engagement_root(store.engagement_id) + "/findings/" + finding_id),
        "generated_at": utc_now(),
        "artifact_count": len(artifacts),
        "collection_status_counts": _counts(artifacts),
        "artifacts_by_category": _by_category(artifacts, integrity, finding_id=finding_id),
        "artifact_roles": roles,
        "validation_records": [{
            "record_id": record["record_id"], "disposition": record["disposition"],
            "oracle": record["oracle"], "vulnerability_class": record["vulnerability_class"],
            "validator_id": record["validator_id"],
            "evidence_verified": bool(record["evidence_verified"]),
            "integrity_hash": record["integrity_hash"], "created_at": record["created_at"],
        } for record in records],
        "integrity": {
            "checked": sum(1 for value in integrity.values() if value is not None),
            "failed": sorted(aid for aid, value in integrity.items() if value is False),
            "not_checked": sorted(aid for aid, value in integrity.items() if value is None),
            "all_stored_artifacts_valid": all(
                value for value in integrity.values() if value is not None) if integrity else True,
            "note": INTEGRITY_NOTE,
        },
        "evidence_gaps": gaps,
        "notes": [GENERATED_NOTE,
                  "A finding is confirmed only through the finding lifecycle and an independent "
                  "validation record; the contents of this manifest do not confirm anything."],
    }


def verify_manifest(store, manifest: dict) -> dict:
    """Check a previously exported manifest against current persisted state.

    Answers one question: does every artifact this document references still exist, in this
    engagement, with the digest the document recorded? A mismatch means either the manifest or
    the vault changed, and the manifest is the copy -- so the vault wins and the mismatch is
    reported rather than repaired.
    """
    if not isinstance(manifest, dict) or manifest.get("manifest_version") != MANIFEST_VERSION:
        raise ArtifactError("Unsupported manifest version")
    if manifest.get("engagement_id") != store.engagement_id:
        raise ArtifactError("Manifest belongs to a different engagement")
    referenced, mismatched, unknown = [], [], []
    for entries in (manifest.get("artifacts_by_category") or {}).values():
        for entry in entries:
            artifact_id = entry.get("artifact_id")
            referenced.append(artifact_id)
            try:
                current = store.get(artifact_id)
            except ArtifactError:
                unknown.append(artifact_id)
                continue
            if current["sha256"] != entry.get("sha256"):
                mismatched.append({"artifact_id": artifact_id,
                                   "manifest_sha256": entry.get("sha256"),
                                   "current_sha256": current["sha256"]})
            elif current["collection_status"] != entry.get("collection_status"):
                mismatched.append({"artifact_id": artifact_id,
                                   "manifest_collection_status": entry.get("collection_status"),
                                   "current_collection_status": current["collection_status"]})
    return {
        "engagement_id": store.engagement_id,
        "manifest_type": manifest.get("manifest_type"),
        "referenced": len(referenced),
        "unknown_artifacts": unknown,
        "mismatched_artifacts": mismatched,
        "consistent": not unknown and not mismatched,
        "note": "The persisted records are authoritative; a manifest is a derived document.",
    }
