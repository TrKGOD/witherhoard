"""Materialize the derived logical layout as real files, for one export.

The vault stores each artifact once, content-addressed, under a digest-named file. That is
right for storage and unusable for a human: nobody can read
``.local/evidence/eng-1/9f86d0...png`` and know it is the screenshot of step 2. An export
writes the logical tree *once, on request*, into a destination the operator names -- so the
engagement keeps one copy of every byte and the operator still gets a readable package.

Safety rules, all enforced here rather than trusted to callers:

* the destination is confined with :func:`core.pathsafe.resolve_within`, and every path
  component of the derived logical path is re-validated as a plain name, so neither a
  category nor an attacker-supplied display name can escape it;
* only an artifact with stored bytes is written; ``proposed_not_executed`` and ``missing``
  appear in the manifest as the gaps they are and produce no file;
* every artifact's SHA-256 is re-verified through the vault before it is written, and an
  artifact that fails verification is refused, not exported with a warning;
* the manifest is written beside the files and names, for each entry, its collection state.
"""
from __future__ import annotations

import json
from pathlib import Path

from core.artifacts import model
from core.artifacts.manifest import engagement_manifest, finding_manifest
from core.artifacts.model import ArtifactError
from core.pathsafe import PathSafetyError, is_link_like, resolve_within

#: Upper bound on one export, so a mistaken call cannot fill a disk.
MAX_EXPORT_BYTES = 512 * 1024 * 1024
MAX_EXPORT_FILES = 5000


class ExportError(RuntimeError):
    pass


def _destination(destination) -> Path:
    root = Path(destination)
    if is_link_like(root):
        raise ExportError("Export destination must not be a symlink or junction")
    root.mkdir(parents=True, exist_ok=True)
    return root


def _write(root: Path, relative: str, payload: bytes) -> str:
    """Write ``payload`` at ``relative`` under ``root``, proving the path stays inside."""
    parts = [part for part in relative.split("/") if part not in ("", ".")]
    if not parts:
        raise ExportError("Refusing to write an artifact with an empty logical path")
    try:
        target = resolve_within(root, *parts)
    except PathSafetyError as exc:
        raise ExportError("Artifact logical path escapes the export root: " + str(exc)) from exc
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() and is_link_like(target):
        raise ExportError("Export target must not be a symlink or junction: " + relative)
    with open(target, "wb") as handle:
        handle.write(payload)
    return relative


def _artifact_bytes(store, artifact: dict) -> bytes:
    if store.vault is None:
        raise ExportError("An EvidenceVault is required to export stored artifacts")
    outcome = store.verify(artifact["artifact_id"])
    if not outcome.get("valid"):
        raise ExportError("Refusing to export an artifact that failed integrity verification: "
                          + artifact["artifact_id"])
    from core.evidence import EvidenceError
    try:
        return store.vault.read(artifact["evidence_id"])
    except EvidenceError as exc:
        raise ExportError("Could not read artifact " + artifact["artifact_id"] + ": "
                          + str(exc)) from exc


def _relative_for(artifact: dict, *, finding_id: str | None) -> str:
    """Where this artifact goes inside the export, relative to the export root.

    The engagement prefix is dropped: the destination directory *is* the engagement root, so
    repeating it would nest ``engagements/<id>/`` inside a folder the operator already named.
    """
    if finding_id and artifact["category"] not in ("reproduction_script", "poc_package"):
        path = model.finding_evidence_path(
            artifact["category"], engagement_id=artifact["engagement_id"],
            finding_id=finding_id, display_name=artifact["display_name"])
    else:
        path = artifact["logical_path"]
        if path is None:
            raise ExportError("Artifact " + artifact["artifact_id"] + " has no logical path yet")
    prefix = model.engagement_root(artifact["engagement_id"]) + "/"
    return path[len(prefix):] if path.startswith(prefix) else path


def export_finding_package(store, finding_id: str, destination, *,
                           include_unsubstantiated: bool = True) -> dict:
    """Write one finding's evidence package (artifacts + manifest) to ``destination``."""
    manifest = finding_manifest(store, finding_id)
    root = _destination(destination)
    written, skipped, total = [], [], 0
    for artifact in store.by_finding(finding_id):
        if artifact["evidence_id"] is None:
            if include_unsubstantiated:
                skipped.append({"artifact_id": artifact["artifact_id"],
                                "collection_status": artifact["collection_status"],
                                "reason": "no stored bytes; recorded in the manifest only"})
            continue
        payload = _artifact_bytes(store, artifact)
        total += len(payload)
        if total > MAX_EXPORT_BYTES or len(written) >= MAX_EXPORT_FILES:
            raise ExportError("Export exceeds its size or file-count limit")
        written.append(_write(root, _relative_for(artifact, finding_id=finding_id), payload))
    manifest["export"] = {"files_written": sorted(written), "not_written": skipped,
                          "total_bytes": total}
    _write(root, "manifest.json",
           json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"))
    return manifest


def export_engagement_inventory(store, destination) -> dict:
    """Write the engagement manifest and index without materializing every artifact's bytes.

    An engagement can hold far more evidence than an operator wants in one folder, so this
    exports the *inventory*: the manifest, plus a flat index of stable references. Use
    :func:`export_finding_package` for the bytes behind one finding.
    """
    manifest = engagement_manifest(store)
    root = _destination(destination)
    index = [{
        "artifact_id": artifact["artifact_id"], "evidence_id": artifact["evidence_id"],
        "category": artifact["category"], "collection_status": artifact["collection_status"],
        "display_name": artifact["display_name"], "sha256": artifact["sha256"],
        "logical_path": artifact["logical_path"], "finding_ids": artifact["finding_ids"],
    } for artifact in store.by_engagement()]
    _write(root, "manifest.json",
           json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"))
    _write(root, "index.json", json.dumps(
        {"engagement_id": store.engagement_id, "artifact_count": len(index), "artifacts": index},
        indent=2, sort_keys=True).encode("utf-8"))
    return {"engagement_id": store.engagement_id, "manifest": "manifest.json",
            "index": "index.json", "artifact_count": len(index)}


__all__ = ["ExportError", "export_finding_package", "export_engagement_inventory",
           "MAX_EXPORT_BYTES", "MAX_EXPORT_FILES", "ArtifactError"]
