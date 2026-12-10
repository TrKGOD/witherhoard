"""Artifact vocabulary, collection states and logical-path derivation.

The Evidence Vault answers "what bytes are these, and are they intact?". This module answers
"what *is* this artifact, where does it belong in the engagement, and do we actually have it?".

Three rules shape everything here:

* **The vault stays the integrity authority.** No digest is recomputed and no byte is copied.
  An artifact names an ``evidence_id`` and the SHA-256 is read back from ``evidence``.
* **Logical paths are derived, never stored.** ``logical_path`` is a pure function of the
  artifact's category and its origin, so the directory layout in
  ``docs/ARTIFACT_MANAGEMENT.md`` can be regenerated from the database at any time and can
  never drift from it. One artifact appearing under several findings therefore has one
  primary path (its origin) and is *referenced* from each finding's manifest -- which is the
  whole reason the bytes are not duplicated.
* **Collection state is a fact about collection, not about truth.** ``generated`` says this
  framework produced the file; it never says the vulnerability was reproduced. ``validated``
  says a validation record was computed on these bytes and verified them; it is set by the
  validation path, never by a caller describing its own work.
"""
from __future__ import annotations

import re


class ArtifactError(ValueError):
    """Raised when artifact metadata is inconsistent or unsafe."""


# -- categories ---------------------------------------------------------------------------

#: Artifact categories, each mapped to the subtree it lives in. The mapping is what makes the
#: logical layout derivable: a category is the *only* thing that decides which folder an
#: artifact appears in, given its origin.
CATEGORIES: dict[str, str] = {
    "reconnaissance": "reconnaissance",
    "enumeration": "enumeration",
    "attack_surface": "attack-surface",
    "http_request": "requests",
    "http_response": "responses",
    "screenshot": "screenshots",
    "browser_capture": "browser",
    "har": "browser",
    "scanner_import": "imports",
    "tool_output": "tool-output",
    "source_code": "source",
    "authentication_evidence": "authentication",
    "authorization_comparison": "authorization",
    "vulnerability_test": "tool-output",
    "validation_record": "validation",
    "reproduction_script": "scripts",
    "poc_package": "reproduction",
    "report": "reports",
    "operator_file": "imports",
    "supporting": "evidence",
}

#: Categories that belong under a finding's ``evidence/`` subtree when the artifact is linked
#: to a finding. Everything else keeps its origin-based path even when linked.
_FINDING_EVIDENCE_CATEGORIES = frozenset({
    "http_request", "http_response", "screenshot", "source_code", "validation_record",
    "authentication_evidence", "authorization_comparison", "supporting", "browser_capture",
    "har",
})

#: Categories produced by a reproduction package.
_REPRODUCTION_CATEGORIES = frozenset({"reproduction_script", "poc_package"})

# -- collection states --------------------------------------------------------------------

COLLECTED = "collected"
PROPOSED_NOT_EXECUTED = "proposed_not_executed"
MISSING = "missing"
REDACTED_COPY = "redacted_copy"
GENERATED = "generated"
VALIDATED = "validated"

COLLECTION_STATES = (COLLECTED, PROPOSED_NOT_EXECUTED, MISSING, REDACTED_COPY, GENERATED,
                     VALIDATED)

#: States that assert bytes exist in the vault. The database enforces the same rule
#: (migration 018); this is the in-process copy so a caller gets a useful error first.
STATES_WITH_EVIDENCE = frozenset({COLLECTED, REDACTED_COPY, GENERATED, VALIDATED})
STATES_WITHOUT_EVIDENCE = frozenset({PROPOSED_NOT_EXECUTED, MISSING})

#: States that may substantiate a claim. A proposed request and a generated script are not
#: proof of anything, and `missing` is the absence of proof; the reporting and validation
#: paths read this set rather than re-deriving the rule.
SUBSTANTIATING_STATES = frozenset({COLLECTED, REDACTED_COPY, VALIDATED})

ROLES = ("supporting", "required", "context", "refuting")

_SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 ._-]{0,119}")


def validate_category(category: str) -> str:
    if category not in CATEGORIES:
        raise ArtifactError("Unknown artifact category: " + str(category)
                            + " (expected one of: " + ", ".join(sorted(CATEGORIES)) + ")")
    return category


def validate_collection_status(status: str) -> str:
    if status not in COLLECTION_STATES:
        raise ArtifactError("Unknown collection_status: " + str(status)
                            + " (expected one of: " + ", ".join(COLLECTION_STATES) + ")")
    return status


def validate_role(role: str) -> str:
    if role not in ROLES:
        raise ArtifactError("Unknown artifact role: " + str(role))
    return role


def validate_display_name(name: str) -> str:
    """A display name is shown in manifests and used to build export filenames.

    It is therefore restricted to a conservative character set with no path separators, no
    traversal and no leading dot, so an attacker-controlled original filename cannot steer an
    export outside its directory. The untouched original is kept separately in
    ``original_filename`` for provenance.
    """
    if not isinstance(name, str) or not _SAFE_NAME.fullmatch(name) or ".." in name:
        raise ArtifactError("display_name must be 1-120 safe characters without path separators")
    return name


def consistency_error(status: str, evidence_id) -> str | None:
    """Why ``status`` and the presence of ``evidence_id`` contradict each other, or None."""
    if status in STATES_WITH_EVIDENCE and not evidence_id:
        return ("collection_status=" + status + " asserts stored bytes, so an evidence_id from "
                "the vault is required")
    if status in STATES_WITHOUT_EVIDENCE and evidence_id:
        return ("collection_status=" + status + " asserts that nothing was collected, so it "
                "cannot name vault evidence")
    return None


# -- logical layout -----------------------------------------------------------------------

def engagement_root(engagement_id: str) -> str:
    return "engagements/" + str(engagement_id)


def logical_path(category: str, *, engagement_id: str, display_name: str,
                 finding_id: str | None = None, execution_id: str | None = None,
                 package_id: str | None = None, in_finding_evidence: bool = False) -> str:
    """The artifact's primary logical location, derived from its category and origin.

    Precedence, highest first:

    1. a reproduction artifact belongs to its package, under the finding it reproduces;
    2. an artifact explicitly placed in a finding's evidence subtree (``in_finding_evidence``)
       and whose category belongs there;
    3. an artifact produced by an execution belongs under that execution;
    4. otherwise the category's own engagement-level subtree.

    Rule 3 before rule 2 is deliberate when ``in_finding_evidence`` is false: evidence keeps
    the path of the execution that produced it, and each finding's manifest *references* it.
    Nothing is copied, so nothing can diverge.
    """
    validate_category(category)
    validate_display_name(display_name)
    root = engagement_root(engagement_id)
    folder = CATEGORIES[category]

    if category in _REPRODUCTION_CATEGORIES:
        if not finding_id:
            raise ArtifactError("A reproduction artifact must name the finding it reproduces")
        base = root + "/findings/" + str(finding_id) + "/reproduction"
        if package_id:
            base += "/" + str(package_id)
        if category == "reproduction_script":
            return base + "/scripts/" + display_name
        return base + "/" + display_name

    if in_finding_evidence and finding_id and category in _FINDING_EVIDENCE_CATEGORIES:
        return root + "/findings/" + str(finding_id) + "/evidence/" + folder + "/" + display_name

    if execution_id and category in {"http_request", "http_response", "tool_output",
                                     "browser_capture", "har", "vulnerability_test"}:
        return root + "/executions/" + str(execution_id) + "/" + folder + "/" + display_name

    return root + "/" + folder + "/" + display_name


def finding_evidence_path(category: str, *, engagement_id: str, finding_id: str,
                          display_name: str) -> str:
    """Where a finding's manifest shows an artifact, regardless of where it originated."""
    validate_category(category)
    validate_display_name(display_name)
    base = engagement_root(engagement_id) + "/findings/" + str(finding_id) + "/evidence"
    folder = CATEGORIES[category] if category in _FINDING_EVIDENCE_CATEGORIES else "evidence"
    # A category whose own folder is already "evidence" must not produce "evidence/evidence".
    return base + "/" + display_name if folder == "evidence" else base + "/" + folder + "/" + display_name
