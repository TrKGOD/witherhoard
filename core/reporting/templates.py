"""Versioned report templates.

Each builder turns a :class:`ReportContext` into a structured report dict. **Only confirmed
(validated/reported/resolved, integrity-verified) findings appear in confirmed sections.**
Unvalidated findings and scanner candidates are kept in a separate, clearly-labelled section
and are never presented as confirmed vulnerabilities.
"""
from __future__ import annotations

# 1.1 adds the engagement artifact inventory, evidence completeness and integrity, reproduction
# package references with their execution status, full validation history, granular coverage,
# and regression history. Consumers keyed to 1.0 still find every 1.0 key in place.
TEMPLATE_VERSION = "1.1"

_LIMITATIONS = [
    "Hypotheses, observations, rejected findings, and findings awaiting validation are not "
    "presented as confirmed vulnerabilities.",
    "Scanner candidates are leads, not confirmations.",
    "Evidence integrity is re-verified at report time; records failing verification are excluded.",
    "Authorization, scope, test methods and program policy must be confirmed separately by the operator.",
]


METHODOLOGY = [
    "Observation: same-origin discovery through the scope-enforcing HTTP broker; results are 'observed' "
    "graph facts, never authorization.",
    "Hypotheses are generated from graph facts, prioritised with a transparent score, and each must pass "
    "deterministic policy (scope, identity, test class, state-change approval) before anything runs.",
    "Execution happens only through the broker; every request is a ledger execution with linked, "
    "SHA-256-verified evidence.",
    "Validation is independent of the proposer: the engine resolves the evidence itself and judges it "
    "with deterministic oracles; only vault-verified validations can confirm a finding.",
    "A finding is reported as confirmed only after an independent validator confirmed it and its "
    "evidence integrity re-verified at report time.",
]

# General, vetted remediation guidance per validated vulnerability class (not target-specific advice).
REMEDIATION_GUIDANCE = {
    "object_authorization": "Enforce object-level authorization on the server for every request: verify that the "
                            "authenticated principal owns or is permitted to access the referenced object; never "
                            "rely on identifier secrecy.",
    "function_authorization": "Enforce function-level authorization centrally (deny by default): check the caller's "
                              "role or permission for every privileged operation on the server side.",
    "sqli": "Use parameterised queries / prepared statements for all database access and apply least-privilege "
            "database accounts.",
    "reflected_input": "Contextually encode all output, apply a restrictive Content-Security-Policy and validate input.",
    "security_header": "Set the missing security response header at the edge or application layer.",
    "session_management": "Set Secure, HttpOnly and SameSite on session cookies, scope them to the "
                          "narrowest path, and rotate the session identifier on authentication and "
                          "privilege change.",
    "jwt": "Pin the accepted algorithm server-side and reject 'none'; prefer asymmetric signatures, "
           "verify issuer and audience on every request, and keep access-token lifetimes short.",
    "oauth2": "Require PKCE with S256 and an unguessable state parameter, use the authorization code "
              "flow rather than implicit, and allow only exact pre-registered redirect URIs.",
    "oidc": "Advertise and enforce the same policy: support S256 PKCE, disallow implicit response "
            "types and unsigned ID tokens, and authenticate the token endpoint.",
}


def _by_severity(findings) -> dict:
    counts = {}
    for finding in findings:
        counts[finding["severity"]] = counts.get(finding["severity"], 0) + 1
    return dict(sorted(counts.items()))


def _base(ctx, report_type) -> dict:
    return {"report_type": report_type, "template_version": TEMPLATE_VERSION,
            "engagement": ctx.engagement()}


def _coverage_limitations(coverage, regression, completeness, packages) -> list:
    """Limitations the engagement's own ledgers establish. A gap belongs in the report."""
    limitations = []
    if coverage.get("available") is False:
        limitations.append("Granular coverage is not available for this engagement ("
                           + str(coverage.get("reason", "unknown")) + "); the coverage section "
                           "reflects hypotheses only.")
    else:
        summary = (coverage.get("summary") or {}).get("total") or {}
        gaps = summary.get("gaps")
        if gaps:
            limitations.append(f"{gaps} coverage cell(s) remain gaps: not tested, proposed but "
                               "not executed, blocked, or inconclusive. They are not evidence "
                               "of absence.")
        blocked = coverage.get("blocked") or []
        if blocked:
            limitations.append(f"{len(blocked)} test(s) were blocked and never ran; each stays "
                               "visible as an untested area.")
        manual = coverage.get("classes_without_automation") or []
        if manual:
            limitations.append(f"{len(manual)} vulnerability class(es) have no executor or oracle "
                               "in this framework and were not tested automatically: "
                               + ", ".join(manual[:12])
                               + (", ..." if len(manual) > 12 else "") + ".")
    incomplete = completeness.get("incomplete") or []
    if incomplete:
        limitations.append(f"{len(incomplete)} finding(s) have an incomplete evidence package: "
                           + ", ".join(incomplete[:10]) + (", ..." if len(incomplete) > 10 else "")
                           + ".")
    generated_only = (packages.get("by_state") or {}).get("generated", 0)
    if generated_only:
        limitations.append(f"{generated_only} reproduction package(s) were generated but never "
                           "executed. A generated package is not proof that the finding "
                           "reproduces.")
    summary = regression.get("summary") or {}
    if summary.get("findings_with_regressions"):
        limitations.append("Regression detected after a verified fix: "
                           + ", ".join(summary["findings_with_regressions"]) + ".")
    if summary.get("blocked_retests"):
        limitations.append(f"{len(summary['blocked_retests'])} retest(s) were blocked and did not "
                           "run; the finding's state is unchanged and the fix is unverified.")
    return limitations


def _dynamic_limitations(ctx, included, investigation) -> list:
    limitations = list(_LIMITATIONS)
    unverified = [f["finding_id"] for f in included if not f.get("validation_evidence_verified")]
    if unverified:
        limitations.append(
            f"{len(unverified)} confirmed finding(s) were validated before vault-verified evidence resolution "
            "existed (or on embedded data); re-validate them before relying on the evidence chain: "
            + ", ".join(unverified))
    if investigation["hypotheses_without_automated_executor"]:
        limitations.append(
            f"{investigation['hypotheses_without_automated_executor']} hypothesis(es) belong to categories with no "
            "automated executor in this release (injection, reflection, outbound-request); they were generated "
            "but NOT tested.")
    if investigation["untested_endpoints"]:
        limitations.append(f"{len(investigation['untested_endpoints'])} discovered endpoint(s) were never tested.")
    return limitations


def build_technical(ctx) -> dict:
    included, excluded = ctx.confirmed_findings()
    investigation = ctx.investigation()
    granular = ctx.coverage_intelligence()
    regression = ctx.regression_history()
    completeness = ctx.evidence_completeness()
    packages = ctx.reproduction_packages()
    inventory = ctx.artifact_inventory()
    report = _base(ctx, "technical")
    report.update({
        "scope": report["engagement"]["scope"],
        "methodology": METHODOLOGY,
        "confirmed_findings": included,
        "excluded_findings": excluded,
        "remediation_guidance": {f["finding_id"]: REMEDIATION_GUIDANCE.get(f["vulnerability_class"] or "", "")
                                 for f in included},
        "unvalidated": ctx.unvalidated(),
        "unresolved_hypotheses": investigation["unresolved_hypotheses"],
        "coverage": {"by_test_class": investigation["coverage_by_test_class"],
                     "untested_endpoints": investigation["untested_endpoints"],
                     "hypotheses_total": investigation["hypotheses_total"]},
        # The granular ledger, kept beside the hypothesis view rather than replacing it: the
        # hypothesis counts say what the planner did, the ledger says what the engagement
        # actually covered, and they answer different questions.
        "granular_coverage": granular,
        "artifact_inventory": {
            "artifact_count": inventory.get("artifact_count", 0),
            "collection_status_counts": inventory.get("collection_status_counts", {}),
            "by_category": {category: len(entries) for category, entries
                            in (inventory.get("artifacts_by_category") or {}).items()},
            "integrity": inventory.get("integrity", {}),
            "logical_root": inventory.get("logical_root"),
            "available": inventory.get("available", True),
            "reason": inventory.get("reason"),
        },
        "evidence_completeness": completeness,
        "reproduction_packages": packages,
        "validation_history": ctx.validation_history(),
        "regression_history": regression,
        "execution_summary": ctx.execution_summary(),
        "confirmed_count": len(included),
        "limitations": _dynamic_limitations(ctx, included, investigation)
        + _coverage_limitations(granular, regression, completeness, packages),
    })
    return report


def _coverage_headline(coverage) -> dict:
    """What was actually covered, in the two numbers an executive summary can carry.

    ``concluded`` counts cells where a test ran and answered; ``gaps`` counts everything else.
    A gap is never rounded away: "we tested everything" is a claim this framework will not
    make on the strength of a plan.
    """
    if coverage.get("available") is False:
        return {"available": False, "reason": coverage.get("reason")}
    total = (coverage.get("summary") or {}).get("total") or {}
    return {"available": True, "coverage_cells": total.get("items", 0),
            "tests_executed": total.get("executed", 0),
            "conclusive": total.get("concluded", 0), "gaps": total.get("gaps", 0),
            "note": "A gap is an untested, proposed, blocked or inconclusive area, not a "
                    "statement that it is secure."}


def build_executive(ctx) -> dict:
    included, _ = ctx.confirmed_findings()
    regression = ctx.regression_history()
    completeness = ctx.evidence_completeness()
    coverage = ctx.coverage_intelligence()
    report = _base(ctx, "executive")
    report.update({
        "executive_summary": f"{len(included)} independently validated finding(s) in scope.",
        "overall_posture": "needs_attention" if included else "no_confirmed_findings",
        "confirmed_by_severity": _by_severity(included),
        "key_risks": [{"title": f["title"], "severity": f["severity"],
                       "asset": f["asset"]} for f in included[:5]],
        "remediation_priorities": [f["finding_id"] for f in included
                                   if f["severity"] in ("critical", "high")],
        # A regression after a verified fix changes what an executive has to decide, so it is
        # named here rather than left for the technical report.
        "regressions_detected": (regression.get("summary") or {}).get(
            "findings_with_regressions", []),
        "fixes_verified": ((regression.get("summary") or {}).get("by_outcome") or {}).get(
            "FIX_VERIFIED", 0),
        "coverage_headline": _coverage_headline(coverage),
        "limitations": list(_LIMITATIONS) + _coverage_limitations(
            coverage, regression, completeness, ctx.reproduction_packages()),
    })
    return report


def build_attack_surface(ctx) -> dict:
    report = _base(ctx, "attack_surface")
    report["surface"] = ctx.attack_surface()
    return report


def build_tool_execution(ctx) -> dict:
    included, _ = ctx.confirmed_findings()
    unvalidated = ctx.unvalidated()
    report = _base(ctx, "tool_execution")
    report.update({
        "tool_execution": ctx.tool_execution(),
        "candidates_generated": len(unvalidated["candidate_observations"]),
        "findings_confirmed": len(included),
    })
    return report


def build_evidence_package(ctx) -> dict:
    included, _ = ctx.confirmed_findings()
    report = _base(ctx, "evidence_package")
    report.update({
        "packages": [{"finding_id": f["finding_id"], "evidence": f["evidence"],
                      "validation_records": f["validation_records"]} for f in included],
        # The derived manifests, which carry the logical organization, collection state and
        # integrity of every artifact. They are regenerated here, not read from a stored copy:
        # a manifest is a view of the catalogue, never a second source of truth.
        "artifact_inventory": ctx.artifact_inventory(),
        "finding_manifests": ctx.finding_manifests(),
        "evidence_completeness": ctx.evidence_completeness(),
        "reproduction_packages": ctx.reproduction_packages(),
        "validation_history": ctx.validation_history(),
        "regression_history": ctx.regression_history(),
        "note": "Evidence integrity re-verified at report time; references and hashes only — no secrets.",
    })
    return report


def build_coverage(ctx) -> dict:
    """Coverage and regression as their own report: what was tested, and what was not.

    The same ledger views the technical report embeds, without the findings, for the question
    an operator asks between engagements: where are the gaps, and what still needs a retest.
    """
    report = _base(ctx, "coverage")
    coverage = ctx.coverage_intelligence()
    regression = ctx.regression_history()
    completeness = ctx.evidence_completeness()
    report.update({
        "granular_coverage": coverage,
        "hypothesis_coverage": {
            "by_test_class": ctx.investigation()["coverage_by_test_class"],
            "untested_endpoints": ctx.investigation()["untested_endpoints"]},
        "regression_history": regression,
        "evidence_completeness": completeness,
        "limitations": list(_LIMITATIONS) + _coverage_limitations(
            coverage, regression, completeness, ctx.reproduction_packages()),
    })
    return report


BUILDERS = {
    "executive": build_executive,
    "technical": build_technical,
    "coverage": build_coverage,
    "attack_surface": build_attack_surface,
    "tool_execution": build_tool_execution,
    "evidence_package": build_evidence_package,
}
