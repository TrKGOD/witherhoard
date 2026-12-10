"""Generate a reproduction package for a finding, from recorded evidence only.

The generator is deliberately the least powerful component that can do this job. It reads
persisted state, verifies it through the vault, renders text, stores that text as artifacts,
and records the derivation. It has no transport: there is no code path from here to a socket,
so a generated package cannot become a sent request without going through the broker, its
scope checks, its rate limits and -- for anything state-changing -- its per-request operator
approval.

The workflow, in the order the evidence protocol requires:

1. load the finding and its persisted context;
2. collect its artifacts through the artifact catalogue;
3. re-verify every referenced artifact's SHA-256 through the vault, and refuse to build on a
   tampered one;
4. determine the vulnerability class from its validation records (never from a caller);
5. ask :mod:`core.reproduction.requirements` whether the available evidence can support a
   reproduction of that class, and in which single format;
6. render the plan, the script or request template, the README, the references and the config
   example;
7. store each rendered file as a ``generated`` artifact in the vault;
8. record the package, its sources and their digests, with ``reproduction_state='generated'``.

When step 5 says the evidence is insufficient, the package is still recorded -- with what is
missing and a README that says the steps are incomplete. Nothing is inferred to fill a gap,
because a plausible-looking reproduction built on absent evidence is worse than an honest
refusal.
"""
from __future__ import annotations

import hashlib
import json

from core.artifacts import model as artifact_model
from core.artifacts.store import ArtifactStore
from core.artifacts.model import ArtifactError
from core.evidence import EvidenceError
from core.redaction import redact
from core.reproduction import render
from core.reproduction.requirements import BASH, CURL, PYTHON, requirements_for, sufficiency
from core.store import immediate_transaction, new_id, utc_now

GENERATED = "generated"
EXECUTED = "executed"
INDEPENDENTLY_VALIDATED = "independently_validated"
STATES = (GENERATED, EXECUTED, INDEPENDENTLY_VALIDATED)

_SAFE_METHODS = frozenset(render.SAFE_METHODS)

_UNIVERSAL_LIMITATIONS = (
    "This package reproduces one recorded observation with one technique. It does not "
    "establish the full exploitability, blast radius or business impact of the issue.",
    "Being able to send these requests is not authorization to send them. Confirm the "
    "engagement's written authorization, scope and test window first.",
    "No destructive, persistence, denial-of-service, stealth, bulk-extraction or "
    "credential-guessing step is included, by design.",
)


class ReproductionError(ValueError):
    pass


class ReproductionGenerator:
    """Builds and records reproduction packages for one engagement."""

    GENERATOR_ID = "reproduction-generator"
    VERSION = "1.0"

    def __init__(self, store, engagement_id: str, vault, *, artifacts=None, audit=None):
        self.store = store
        self.engagement_id = engagement_id
        self.vault = vault
        self.artifacts = artifacts or ArtifactStore(store.connection, engagement_id, vault=vault)
        self.audit = audit or (lambda event, details: None)

    # -- 1. finding context ----------------------------------------------------------------
    def _finding(self, finding_id: str):
        row = self.store.connection.execute(
            "SELECT * FROM findings WHERE finding_id=? AND engagement_id=?",
            (finding_id, self.engagement_id)).fetchone()
        if row is None:
            raise ReproductionError("Unknown finding in this engagement: " + str(finding_id))
        return row

    def _vulnerability_class(self, finding_id: str, override=None) -> str | None:
        """The class a validation record assigned, or the caller's hint only if none did.

        A record wins over a hint, always: the class decides the reproduction's shape and
        requirements, and letting a caller rename it would let them pick an easier contract.
        """
        row = self.store.connection.execute(
            "SELECT vulnerability_class FROM validation_records WHERE finding_id=? "
            "AND engagement_id=? ORDER BY created_at DESC,rowid DESC LIMIT 1",
            (finding_id, self.engagement_id)).fetchone()
        if row is not None:
            return row["vulnerability_class"]
        return override

    # -- 2 & 3. evidence, verified ---------------------------------------------------------
    def _verified_artifacts(self, finding_id: str) -> tuple[list, list]:
        """Every artifact linked to the finding, with its integrity re-checked.

        Returns ``(usable, failed)``. ``usable`` holds artifacts in a substantiating state
        whose bytes verified; ``failed`` holds any whose digest no longer matches, which is a
        refusal condition rather than a warning.
        """
        usable, failed = [], []
        for artifact in self.artifacts.by_finding(finding_id):
            if artifact["evidence_id"] is None:
                continue
            outcome = self.artifacts.verify(artifact["artifact_id"])
            if not outcome.get("valid"):
                failed.append({"artifact_id": artifact["artifact_id"],
                               "evidence_id": artifact["evidence_id"],
                               "reason": outcome.get("error", "SHA-256 mismatch")})
                continue
            if artifact["collection_status"] in artifact_model.SUBSTANTIATING_STATES:
                usable.append(artifact)
        return usable, failed

    def _read_json_artifact(self, artifact: dict):
        """Decode a broker request/response artifact. Returns None when it is not JSON."""
        try:
            raw = self.vault.read(artifact["evidence_id"])
        except EvidenceError:
            return None
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return None
        return parsed if isinstance(parsed, dict) else None

    def _recorded_requests(self, artifacts: list) -> list:
        """The requests the broker actually sent, in capture order, with their identities.

        This is what makes the package a *reproduction* rather than a guess: each step is a
        request that demonstrably went out, read back from its own vaulted artifact.
        """
        steps = []
        for artifact in artifacts:
            if artifact["category"] != "http_request":
                continue
            document = self._read_json_artifact(artifact)
            if document is None or not document.get("url"):
                continue
            steps.append({
                "label": document.get("request_id") or artifact["display_name"],
                "method": str(document.get("method", "GET")).upper(),
                "url": document["url"],
                "headers": document.get("headers") or {},
                "body": document.get("body") if isinstance(document.get("body"), str) else None,
                "identity": document.get("identity"),
                "artifact_id": artifact["artifact_id"],
            })
        return steps

    def _observed_behavior(self, artifacts: list) -> str | None:
        """What the responses actually showed, stated as status codes and sizes, not as a claim."""
        observations = []
        for artifact in artifacts:
            if artifact["category"] != "http_response":
                continue
            document = self._read_json_artifact(artifact)
            if document is None:
                continue
            body = document.get("body")
            observations.append(
                f"`{artifact['display_name']}`: HTTP {document.get('status')} from "
                f"{document.get('url')}, {len(body) if isinstance(body, str) else 0} body bytes"
                + (" (truncated)" if document.get("body_truncated") else ""))
        if not observations:
            return None
        return ("\n".join("- " + line for line in observations)
                + "\n\nThese are the recorded responses. Whether they demonstrate the finding "
                  "is the validation engine's judgement, recorded separately.")

    # -- 6 & 7. rendering ------------------------------------------------------------------
    def _plan_context(self, finding, needs: dict, enough: dict, steps: list, artifacts: list,
                      *, package_id: str, version: int, state: str) -> dict:
        read_only = all(step["method"] in _SAFE_METHODS for step in steps) if steps else True
        identities = sorted({step["identity"] for step in steps if step.get("identity")})
        environment: set = set()
        for step in steps:
            _, placeholders = render.sanitize_headers(step["headers"])
            environment.update(placeholders.values())
        asset = redact(str(finding["asset"]))
        required_identities = list(identities)
        if needs["required_identities"] > len(identities):
            required_identities.append(
                f"{needs['required_identities']} distinct authorized identities are required "
                f"for this class; {len(identities)} are recorded in the evidence. Supply the "
                "remaining identity from the control plane -- it is never inferred here.")
        configuration = [f"Set {variable} in the environment before running."
                         for variable in sorted(environment)]
        if needs.get("operator_infrastructure"):
            configuration.append(needs["operator_infrastructure"])
        limitations = list(_UNIVERSAL_LIMITATIONS)
        if needs.get("technique_note"):
            limitations.insert(0, "Technique scope: " + needs["technique_note"])
        if not read_only:
            limitations.insert(0, "This reproduction includes a state-changing request. It is "
                                  "rendered refused, not armed: send it only through the broker, "
                                  "which requires per-request operator approval.")
        return {
            "package_id": package_id, "version": version,
            "finding_id": finding["finding_id"], "engagement_id": self.engagement_id,
            "title": redact(str(finding["title"])),
            "asset": asset, "severity": finding["severity"],
            "finding_status": finding["status"],
            "vulnerability_class": needs["vulnerability_class"],
            "shape": needs.get("shape"), "output_format": needs["output_format"],
            "reproduction_state": state,
            "evidence_sufficient": enough["sufficient"],
            "missing_evidence": enough["blocking_artifact_types"],
            "read_only": read_only,
            "preconditions": [redact(str(item)) for item in
                              json.loads(finding["preconditions_json"] or "[]")],
            "required_identities": required_identities,
            "required_identity_labels": identities,
            "required_configuration": configuration,
            "environment_variables": sorted(environment),
            "steps": self._steps(needs, steps, enough),
            "plan_requests": [{"label": step["label"], "method": step["method"],
                               "url": step["url"], "identity": step.get("identity"),
                               "source_artifact_id": step["artifact_id"]} for step in steps],
            "expected_behavior": self._expected(needs),
            "observed_behavior": self._observed_behavior(artifacts),
            "cleanup": self._cleanup(read_only),
            "limitations": limitations,
            "evidence_references": [{
                "artifact_id": artifact["artifact_id"], "evidence_id": artifact["evidence_id"],
                "artifact_type": artifact["artifact_type"], "category": artifact["category"],
                "collection_status": artifact["collection_status"], "sha256": artifact["sha256"],
            } for artifact in artifacts],
        }

    @staticmethod
    def _steps(needs: dict, steps: list, enough: dict) -> list:
        if not enough["sufficient"]:
            return ["The recorded evidence does not support a reproduction of this class. "
                    "Missing: " + ", ".join(enough["blocking_artifact_types"] or ["unknown"])
                    + ". No steps have been inferred."]
        described = [
            (f"Send the recorded request `{step['label']}`: {step['method']} {step['url']}"
             + (f" as identity `{step['identity']}`" if step.get("identity") else ""))
            for step in steps]
        if not described:
            return ["No recorded request could be recovered from the referenced evidence, so no "
                    "step has been written."]
        shape = needs.get("shape")
        if shape == "pair":
            described.append("Compare the two responses: status, and the normalized body "
                             "representation. The comparison is the proof, not either response.")
        elif shape == "triple":
            described.append("Compare the baseline against the true and false variants. A "
                             "differential that tracks the boolean, and not merely the echoed "
                             "payload, is the signal.")
        elif shape == "single_response":
            described.append("Read the operator-run callback listener's log for this probe's "
                             "marker. Its absence does not refute the finding.")
        else:
            described.append("Judge the single response against the oracle's criterion for this "
                             "class, recorded in the validation record.")
        described.append("Collect the request and response as evidence, then have an "
                         "independent validator judge them. This package does not confirm "
                         "anything by itself.")
        return described

    @staticmethod
    def _expected(needs: dict) -> str:
        return ("A correctly behaving application denies, rejects or neutralizes this input, so "
                f"the condition the {needs['vulnerability_class']} oracle looks for does not "
                "appear. Any other outcome is what the finding reports.")

    @staticmethod
    def _cleanup(read_only: bool) -> list:
        if read_only:
            return ["No cleanup is required: every step is a read-only request that changes no "
                    "server-side state.",
                   "Delete any local response capture that was not registered as engagement "
                   "evidence."]
        return ["This reproduction contains a state-changing step. Agree the rollback with the "
                "operator and the application owner *before* sending it, and record what was "
                "changed.",
                "Delete any local response capture that was not registered as engagement "
                "evidence."]

    def _render_files(self, context: dict, steps: list) -> list:
        """The files of the package: ``[(filename, category, artifact_type, bytes)]``."""
        files = [
            ("README.md", "poc_package", "reproduction_notes",
             render.render_readme(context).encode("utf-8")),
            ("reproduction-plan.json", "poc_package", "reproduction_plan",
             render.render_plan(context).encode("utf-8")),
            ("references.json", "poc_package", "evidence_references",
             render.render_references(context).encode("utf-8")),
            ("config.example.json", "poc_package", "configuration_template",
             render.render_config_example(context).encode("utf-8")),
        ]
        if not context["evidence_sufficient"] or not steps:
            return files
        primary = context["output_format"]
        read_only = context["read_only"]
        if primary == PYTHON:
            files.append(("reproduce.py", "reproduction_script", "reproduction_script",
                          render.render_python(
                              steps, vulnerability_class=context["vulnerability_class"],
                              comparison=self._comparison_note(context["shape"]),
                              read_only=read_only).encode("utf-8")))
        elif primary == BASH:
            files.append(("reproduce.sh", "reproduction_script", "reproduction_script",
                          render.render_bash_callback(
                              steps[0],
                              callback_note=context["required_configuration"][-1]
                              if context["required_configuration"] else "",
                              read_only=read_only).encode("utf-8")))
        elif primary == CURL:
            files.append(("curl.sh", "reproduction_script", "reproduction_script",
                          render.render_curl(steps[0], read_only=read_only).encode("utf-8")))
        for index, step in enumerate(steps):
            name = "request.txt" if len(steps) == 1 else f"request-{index + 1}.txt"
            files.append((name, "reproduction_script", "http_request_template",
                          render.render_raw_request(step).encode("utf-8")))
        return files

    @staticmethod
    def _comparison_note(shape) -> str:
        return {
            "pair": "    The same request as two authorized identities. A matching successful\n"
                    "    response for the identity that should not have access is the signal.",
            "triple": "    A baseline and a boolean true/false pair. A differential that tracks\n"
                      "    the boolean, and not merely the echoed payload, is the signal.",
        }.get(shape, "    One request, judged against this class's oracle criterion.")

    # -- the public entry point ------------------------------------------------------------
    def generate(self, finding_id: str, *, vulnerability_class: str | None = None,
                 generated_by: str | None = None) -> dict:
        """Build and record a reproduction package for ``finding_id``.

        Never executes anything and never writes outside the vault. The returned record names
        the artifacts produced; :func:`core.reproduction.export_package` materializes them.
        """
        finding = self._finding(finding_id)
        vclass = self._vulnerability_class(finding_id, vulnerability_class)
        if not vclass:
            raise ReproductionError(
                "The finding has no validation record and no vulnerability class was supplied, "
                "so the reproduction requirements cannot be determined")
        usable, failed = self._verified_artifacts(finding_id)
        if failed:
            raise ReproductionError(
                "Refusing to build a reproduction on evidence that failed integrity "
                "verification: " + ", ".join(item["artifact_id"] for item in failed))
        needs = requirements_for(vclass)
        enough = sufficiency(vclass, {artifact["artifact_type"] for artifact in usable})
        steps = self._recorded_requests(usable) if enough["sufficient"] else []
        package_id = new_id("repro")
        generated_by = generated_by or self.GENERATOR_ID

        with immediate_transaction(self.store.connection):
            version, previous = self._next_version(finding_id)
            context = self._plan_context(finding, needs, enough, steps, usable,
                                         package_id=package_id, version=version, state=GENERATED)
            generated_ids = []
            for filename, category, artifact_type, payload in self._render_files(context, steps):
                artifact = self.artifacts.register_capture(
                    self.vault, category=category, artifact_type=artifact_type,
                    filename=filename, content=payload, captured_by=generated_by,
                    display_name=filename, redacted=True,
                    collection_status=artifact_model.GENERATED,
                    description="Generated reproduction package file (" + filename + ").",
                    finding_id=finding_id, finding_role="context",
                    source_tool=self.GENERATOR_ID,
                    provenance={"package_id": package_id, "package_version": version,
                                "generator_version": self.VERSION})
                generated_ids.append(artifact["artifact_id"])
            source_ids = [artifact["artifact_id"] for artifact in usable]
            hashes = [{"artifact_id": artifact["artifact_id"],
                       "evidence_id": artifact["evidence_id"], "sha256": artifact["sha256"]}
                      for artifact in usable]
            record = {
                "package_id": package_id, "engagement_id": self.engagement_id,
                "finding_id": finding_id, "version": version,
                "vulnerability_class": vclass, "output_format": needs["output_format"],
                "reproduction_state": GENERATED,
                "evidence_sufficient": bool(enough["sufficient"]),
                "missing_evidence": enough["blocking_artifact_types"],
                "plan": context, "source_artifact_ids": source_ids,
                "source_evidence_hashes": hashes, "generated_artifact_ids": generated_ids,
                "generated_by": generated_by,
            }
            self.store.connection.execute(
                """INSERT INTO reproduction_packages(package_id,engagement_id,finding_id,version,
                   vulnerability_class,output_format,reproduction_state,evidence_sufficient,
                   missing_evidence_json,plan_json,source_artifact_ids_json,
                   source_evidence_hashes_json,generated_artifact_ids_json,execution_ids_json,
                   integrity_hash,generated_by,created_at,updated_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,'[]',?,?,?,?)""",
                (package_id, self.engagement_id, finding_id, version, vclass,
                 needs["output_format"], GENERATED, 1 if enough["sufficient"] else 0,
                 json.dumps(enough["blocking_artifact_types"]),
                 json.dumps(context, sort_keys=True, default=str), json.dumps(source_ids),
                 json.dumps(hashes, sort_keys=True), json.dumps(generated_ids),
                 package_integrity_hash(record), generated_by, utc_now(), utc_now()))
            if previous:
                self.store.connection.execute(
                    "UPDATE reproduction_packages SET superseded_by=?,updated_at=? "
                    "WHERE package_id=? AND engagement_id=?",
                    (package_id, utc_now(), previous, self.engagement_id))
            for artifact_id in generated_ids:
                for source_id in source_ids:
                    self.store.connection.execute(
                        "INSERT OR IGNORE INTO artifact_relationships(artifact_id,"
                        "related_artifact_id,engagement_id,relationship,created_at) "
                        "VALUES(?,?,?,'generated_from',?)",
                        (artifact_id, source_id, self.engagement_id, utc_now()))
        self.audit("reproduction.package_generated", {
            "package_id": package_id, "finding_id": finding_id, "version": version,
            "vulnerability_class": vclass, "output_format": needs["output_format"],
            "evidence_sufficient": bool(enough["sufficient"]),
            "state": GENERATED,
            "note": "Generated files only. Nothing was executed."})
        return self.get(package_id)

    def _next_version(self, finding_id: str) -> tuple[int, str | None]:
        row = self.store.connection.execute(
            "SELECT package_id,version FROM reproduction_packages WHERE engagement_id=? "
            "AND finding_id=? ORDER BY version DESC LIMIT 1",
            (self.engagement_id, finding_id)).fetchone()
        return (1, None) if row is None else (int(row["version"]) + 1, row["package_id"])

    # -- state transitions -----------------------------------------------------------------
    def mark_executed(self, package_id: str, execution_ids) -> dict:
        """Record that this package's requests were executed, naming the ledger executions.

        Only an execution this engagement actually performed counts. ``executed`` is still not
        ``validated``: it says requests went out, not that anybody judged the result.
        """
        ids = [ref for ref in dict.fromkeys(execution_ids or []) if isinstance(ref, str)]
        if not ids:
            raise ReproductionError("Marking a package executed requires its execution ids")
        with immediate_transaction(self.store.connection):
            package = self._package_row(package_id)
            if package["reproduction_state"] == INDEPENDENTLY_VALIDATED:
                raise ReproductionError("An independently validated package cannot go back to "
                                        "executed")
            for execution_id in ids:
                row = self.store.connection.execute(
                    "SELECT 1 FROM executions WHERE execution_id=? AND engagement_id=?",
                    (execution_id, self.engagement_id)).fetchone()
                if row is None:
                    raise ReproductionError("Unknown execution in this engagement: "
                                            + str(execution_id))
            self.store.connection.execute(
                "UPDATE reproduction_packages SET reproduction_state=?,execution_ids_json=?,"
                "updated_at=? WHERE package_id=? AND engagement_id=?",
                (EXECUTED, json.dumps(ids), utc_now(), package_id, self.engagement_id))
        self.audit("reproduction.package_executed",
                   {"package_id": package_id, "executions": len(ids)})
        return self.get(package_id)

    def mark_independently_validated(self, package_id: str, record_id: str) -> dict:
        """Attach the independent validation record that judged this reproduction's evidence.

        Three conditions, all read from persisted state: the record belongs to this engagement
        and this finding; it verified vault evidence itself (``evidence_verified``); and its
        validator is not the finding's proposer. Without all three the package stays where it
        is -- the whole point of the state being separate from ``generated``.
        """
        with immediate_transaction(self.store.connection):
            package = self._package_row(package_id)
            record = self.store.connection.execute(
                "SELECT record_id,finding_id,validator_id,evidence_verified,disposition "
                "FROM validation_records WHERE record_id=? AND engagement_id=?",
                (record_id, self.engagement_id)).fetchone()
            if record is None:
                raise ReproductionError("Unknown validation record in this engagement: "
                                        + str(record_id))
            if record["finding_id"] != package["finding_id"]:
                raise ReproductionError("The validation record concerns a different finding")
            if not record["evidence_verified"]:
                raise ReproductionError("A validation record that did not verify vault evidence "
                                        "cannot make a reproduction independently validated")
            finding = self._finding(package["finding_id"])
            if str(record["validator_id"]).strip() == str(finding["proposed_by"]).strip():
                raise ReproductionError("The proposing agent cannot be the independent validator "
                                        "of its own reproduction")
            if package["reproduction_state"] == GENERATED:
                raise ReproductionError("A generated package was never executed, so there is "
                                        "nothing for an independent validator to have judged")
            self.store.connection.execute(
                "UPDATE reproduction_packages SET reproduction_state=?,validation_record_id=?,"
                "updated_at=? WHERE package_id=? AND engagement_id=?",
                (INDEPENDENTLY_VALIDATED, record_id, utc_now(), package_id, self.engagement_id))
        self.audit("reproduction.package_independently_validated",
                   {"package_id": package_id, "record_id": record_id,
                    "disposition": record["disposition"]})
        return self.get(package_id)

    # -- reads -----------------------------------------------------------------------------
    def _package_row(self, package_id: str):
        row = self.store.connection.execute(
            "SELECT * FROM reproduction_packages WHERE package_id=? AND engagement_id=?",
            (package_id, self.engagement_id)).fetchone()
        if row is None:
            raise ReproductionError("Unknown reproduction package in this engagement: "
                                    + str(package_id))
        return row

    def get(self, package_id: str) -> dict:
        return self._as_dict(self._package_row(package_id))

    def for_finding(self, finding_id: str, *, current_only: bool = False) -> list[dict]:
        clause = " AND superseded_by IS NULL" if current_only else ""
        rows = self.store.connection.execute(
            "SELECT * FROM reproduction_packages WHERE engagement_id=? AND finding_id=?"
            + clause + " ORDER BY version", (self.engagement_id, finding_id)).fetchall()
        return [self._as_dict(row) for row in rows]

    def current(self, finding_id: str) -> dict | None:
        packages = self.for_finding(finding_id, current_only=True)
        return packages[-1] if packages else None

    def verify(self, package_id: str) -> dict:
        """Is this package still what it was, and does its source evidence still verify?

        Two independent questions. The package record's own integrity hash proves the
        derivation was not rewritten; re-verifying each source artifact proves the evidence it
        was built from is unchanged. A regression retest months later needs both answers.
        """
        package = self.get(package_id)
        material = {key: package[key] for key in (
            "package_id", "engagement_id", "finding_id", "version", "vulnerability_class",
            "output_format", "reproduction_state", "evidence_sufficient", "missing_evidence",
            "plan", "source_artifact_ids", "source_evidence_hashes", "generated_artifact_ids",
            "generated_by")}
        # The stored hash was computed with reproduction_state='generated'; the state is the one
        # field allowed to advance, so it is normalised out of the comparison.
        material["reproduction_state"] = GENERATED
        record_intact = package_integrity_hash(material) == package["integrity_hash"]
        sources, drifted = [], []
        for item in package["source_evidence_hashes"]:
            outcome = self.artifacts.verify(item["artifact_id"])
            current = self.store.connection.execute(
                "SELECT sha256 FROM evidence WHERE evidence_id=? AND engagement_id=?",
                (item["evidence_id"], self.engagement_id)).fetchone()
            matches = bool(current) and current["sha256"] == item["sha256"]
            sources.append({"artifact_id": item["artifact_id"], "recorded_sha256": item["sha256"],
                            "current_sha256": current["sha256"] if current else None,
                            "matches_recorded": matches, "bytes_valid": outcome.get("valid")})
            if not matches or not outcome.get("valid"):
                drifted.append(item["artifact_id"])
        generated = []
        for artifact_id in package["generated_artifact_ids"]:
            try:
                generated.append({"artifact_id": artifact_id,
                                  "valid": self.artifacts.verify(artifact_id).get("valid")})
            except ArtifactError:
                generated.append({"artifact_id": artifact_id, "valid": False,
                                  "reason": "artifact is no longer catalogued"})
        return {
            "package_id": package_id, "record_intact": record_intact,
            "source_artifacts": sources, "drifted_source_artifacts": drifted,
            "generated_artifacts": generated,
            "usable_for_retest": record_intact and not drifted
            and all(item.get("valid") for item in generated),
            "note": ("A package is usable for a retest only when its own record is intact and "
                     "every artifact it was derived from still verifies."),
        }

    @staticmethod
    def _as_dict(row) -> dict:
        return {
            "package_id": row["package_id"], "engagement_id": row["engagement_id"],
            "finding_id": row["finding_id"], "version": int(row["version"]),
            "vulnerability_class": row["vulnerability_class"],
            "output_format": row["output_format"],
            "reproduction_state": row["reproduction_state"],
            "evidence_sufficient": bool(row["evidence_sufficient"]),
            "missing_evidence": json.loads(row["missing_evidence_json"]),
            "plan": json.loads(row["plan_json"]),
            "source_artifact_ids": json.loads(row["source_artifact_ids_json"]),
            "source_evidence_hashes": json.loads(row["source_evidence_hashes_json"]),
            "generated_artifact_ids": json.loads(row["generated_artifact_ids_json"]),
            "execution_ids": json.loads(row["execution_ids_json"]),
            "validation_record_id": row["validation_record_id"],
            "integrity_hash": row["integrity_hash"], "generated_by": row["generated_by"],
            "superseded_by": row["superseded_by"], "created_at": row["created_at"],
            "updated_at": row["updated_at"],
            "reproduced": row["reproduction_state"] != GENERATED,
            "independently_validated": row["reproduction_state"] == INDEPENDENTLY_VALIDATED,
        }


def package_integrity_hash(material: dict) -> str:
    """SHA-256 over everything that describes the derivation, so a rewrite is detectable."""
    payload = {key: material[key] for key in sorted(material) if key != "integrity_hash"}
    return "sha256:" + hashlib.sha256(
        json.dumps(payload, sort_keys=True, default=str).encode("utf-8")).hexdigest()


def export_package(generator: ReproductionGenerator, package_id: str, destination) -> dict:
    """Write a package's generated files into ``destination``.

    Reuses the artifact exporter's confinement and verification: nothing is written for an
    artifact that fails integrity verification, and a logical path cannot escape the root.
    """
    from core.artifacts.export import ExportError, _destination, _write

    package = generator.get(package_id)
    root = _destination(destination)
    written = []
    for artifact_id in package["generated_artifact_ids"]:
        artifact = generator.artifacts.get(artifact_id)
        outcome = generator.artifacts.verify(artifact_id)
        if not outcome.get("valid"):
            raise ExportError("Refusing to export a package file that failed integrity "
                              "verification: " + artifact_id)
        payload = generator.vault.read(artifact["evidence_id"])
        subdirectory = {"reproduction_script": "scripts"}.get(artifact["category"], "")
        name = artifact["display_name"]
        if name.endswith(".txt") and artifact["artifact_type"] == "http_request_template":
            subdirectory = "requests"
        elif name in ("curl.sh",):
            subdirectory = "requests"
        elif name == "references.json":
            subdirectory = "evidence"
        elif name == "config.example.json":
            subdirectory = "config"
        relative = (subdirectory + "/" + name) if subdirectory else name
        written.append(_write(root, relative, payload))
    manifest = {
        "manifest_version": "1.0", "manifest_type": "reproduction_package",
        "package_id": package_id, "finding_id": package["finding_id"],
        "engagement_id": package["engagement_id"], "version": package["version"],
        "vulnerability_class": package["vulnerability_class"],
        "output_format": package["output_format"],
        "reproduction_state": package["reproduction_state"],
        "evidence_sufficient": package["evidence_sufficient"],
        "missing_evidence": package["missing_evidence"],
        "source_evidence_hashes": package["source_evidence_hashes"],
        "files": sorted(written), "integrity_hash": package["integrity_hash"],
        "verification": generator.verify(package_id),
        "generated_at": package["created_at"], "generated_by": package["generated_by"],
        "notes": [render.AUTHORIZATION_BANNER,
                  "A generated package is not evidence of reproduction. The reproduction_state "
                  "field above is the only statement about what was actually done."],
    }
    _write(root, "manifest.json",
           json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8"))
    return manifest
