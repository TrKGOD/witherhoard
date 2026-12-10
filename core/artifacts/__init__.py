"""Artifact management: the logical organization layer over the Evidence Vault.

The vault (``core.evidence.EvidenceVault``) keeps bytes: content-addressed, SHA-256 verified,
optionally AES-256-GCM encrypted, one copy per digest. It deliberately knows nothing about
what an artifact *is* or where it belongs in an engagement, and ``evidence.finding_id`` can
name only one finding.

This package adds that layer without touching the vault:

* :mod:`core.artifacts.model` -- categories, the six collection states, and the pure function
  that derives an artifact's logical path.
* :mod:`core.artifacts.store` -- the catalogue and its relationships, transactional and
  engagement-scoped.
* :mod:`core.artifacts.manifest` -- manifests derived from persisted records on every call.
* :mod:`core.artifacts.export` -- materialize the logical tree once, into a named directory.

See ``docs/ARTIFACT_MANAGEMENT.md``.
"""
from core.artifacts.model import (CATEGORIES, COLLECTED, COLLECTION_STATES, GENERATED, MISSING,
                                  PROPOSED_NOT_EXECUTED, REDACTED_COPY, ROLES,
                                  SUBSTANTIATING_STATES, VALIDATED, ArtifactError, logical_path)
from core.artifacts.store import ArtifactStore

__all__ = ["ArtifactStore", "ArtifactError", "CATEGORIES", "COLLECTION_STATES",
           "SUBSTANTIATING_STATES", "ROLES", "logical_path", "COLLECTED",
           "PROPOSED_NOT_EXECUTED", "MISSING", "REDACTED_COPY", "GENERATED", "VALIDATED"]
