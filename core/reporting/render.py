"""Report renderers: structured report dict -> Markdown / HTML / JSON / SARIF.

Machine-readable output (JSON, SARIF) is kept separate from the human-readable report
(Markdown, HTML). Rendering is pure (no I/O) and escapes untrusted text.
"""
from __future__ import annotations

import html
import json

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note",
                "info": "note", "unknown": "warning"}


def _line(value) -> str:
    """One line of untrusted text: line breaks would let a field forge report structure."""
    return " ".join(str(value if value is not None else "").split())


def _quote(value) -> list:
    """A block of untrusted text, quoted so that it cannot introduce headings of its own."""
    return ["> " + line if line.strip() else ">" for line in str(value if value is not None else "").splitlines()] or [">"]


def _artifact_inventory_lines(inventory: dict) -> list:
    """The engagement's artifact inventory: counts, collection states and integrity."""
    if inventory.get("available") is False:
        return ["## Artifact inventory", "",
                f"- Unavailable: {_line(inventory.get('reason'))}", ""]
    lines = ["## Artifact inventory", "",
             f"- Artifacts catalogued: {inventory.get('artifact_count', 0)}"]
    for state, count in sorted((inventory.get("collection_status_counts") or {}).items()):
        lines.append(f"- {_line(state)}: {count}")
    categories = inventory.get("by_category") or {}
    if categories:
        lines.append("- By category: " + ", ".join(
            f"{_line(name)}={count}" for name, count in sorted(categories.items())))
    integrity = inventory.get("integrity") or {}
    failed, unchecked = integrity.get("failed") or [], integrity.get("not_checked") or []
    lines.append(f"- Integrity checked: {integrity.get('checked', 0)}; "
                 f"failed: {len(failed)}; not checked: {len(unchecked)}")
    for artifact_id in failed:
        lines.append(f"- INTEGRITY FAILED: {_line(artifact_id)}")
    return lines + [""]


def _completeness_lines(completeness: dict) -> list:
    """Evidence completeness per finding. A gap is printed, never implied."""
    lines = ["## Evidence completeness", ""]
    incomplete = completeness.get("incomplete") or []
    if not incomplete:
        lines.append("- Every finding's recorded evidence requirements are satisfied.")
    for finding_id in incomplete:
        detail = (completeness.get("by_finding") or {}).get(finding_id) or {}
        unmet = ", ".join(detail.get("unmet_requirements") or []) or "none"
        recorded = len(detail.get("recorded_missing") or [])
        lines.append(f"- {_line(finding_id)}: missing artifact type(s): {_line(unmet)}; "
                     f"recorded gaps: {recorded}")
    return lines + [""]


def _reproduction_lines(packages: dict) -> list:
    """Reproduction package references and their execution status."""
    lines = ["## Reproduction packages", ""]
    if packages.get("available") is False:
        return lines + [f"- Unavailable: {_line(packages.get('reason'))}", ""]
    by_state = packages.get("by_state") or {}
    if not by_state:
        lines.append("- No reproduction package has been generated.")
    for state, count in sorted(by_state.items()):
        lines.append(f"- {_line(state)}: {count}")
    for finding_id, entries in sorted((packages.get("by_finding") or {}).items()):
        for package in entries:
            status = _line(package["reproduction_state"])
            proof = ("independently validated" if status == "independently_validated"
                     else "executed, not independently validated" if status == "executed"
                     else "GENERATED ONLY — not run, not proof of reproduction")
            lines.append(
                f"- {_line(finding_id)} v{package['version']} ({_line(package['package_id'])}): "
                f"{status} — {proof}; record intact: {package.get('record_intact')}; "
                f"usable for retest: {package.get('usable_for_retest')}")
            for artifact_id in package.get("drifted_source_artifacts") or []:
                lines.append(f"  - SOURCE EVIDENCE DRIFTED: {_line(artifact_id)}")
    return lines + ["", "> " + _line(packages.get("note", "")), ""]


def _validation_history_lines(history: dict) -> list:
    lines = ["## Validation history", "",
             f"- Validation records: {history.get('records_total', 0)}"]
    for disposition, count in sorted((history.get("by_disposition") or {}).items()):
        lines.append(f"- {_line(disposition)}: {count}")
    for finding_id, records in sorted((history.get("by_finding") or {}).items()):
        lines.append(f"- {_line(finding_id)}:")
        for record in records:
            lines.append(
                f"  - {_line(record['disposition'])} by {_line(record['validator_id'])} "
                f"via {_line(record['oracle'])} at {_line(record['at'])} "
                f"(evidence verified: {record['evidence_verified']}, "
                f"record integrity: {record['record_integrity_ok']})")
    return lines + [""]


def _granular_coverage_lines(coverage: dict) -> list:
    """Coverage by endpoint and vulnerability class, plus the untested surface."""
    lines = ["## Coverage intelligence", ""]
    if coverage.get("available") is False:
        return lines + [f"- Unavailable: {_line(coverage.get('reason'))}", ""]
    total = (coverage.get("summary") or {}).get("total") or {}
    lines += [f"- Coverage cells: {total.get('items', 0)}",
              f"- Tests executed: {total.get('executed', 0)}",
              f"- Conclusive (supported or refuted): {total.get('concluded', 0)}",
              f"- Gaps (untested, proposed, blocked or inconclusive): {total.get('gaps', 0)}", ""]
    classes = coverage.get("by_vulnerability_class") or {}
    if classes:
        lines += ["### By vulnerability class", ""]
        for name, bucket in sorted(classes.items()):
            gaps = (bucket.get("not_tested", 0) + bucket.get("inconclusive", 0)
                    + bucket.get("blocked", 0) + bucket.get("needs_operator", 0))
            lines.append(f"- {_line(name)}: {bucket.get('executed', 0)} of "
                         f"{bucket.get('cells', 0)} cell(s) executed, "
                         f"{bucket.get('supported', 0)} supported, "
                         f"{bucket.get('refuted', 0)} refuted, {gaps} gap(s)"
                         + ("" if bucket.get("automated_executor") else " [operator-led only]"))
        lines.append("")
    endpoints = coverage.get("by_endpoint") or []
    if endpoints:
        lines += ["### By endpoint", ""]
        for entry in endpoints[:50]:
            executed = sorted(name for name, bucket in (entry.get("by_class") or {}).items()
                              if bucket.get("executed"))
            lines.append(
                f"- {_line(entry.get('method'))} {_line(entry.get('endpoint'))}: "
                f"{'tested' if entry.get('executed_any') else 'NEVER TESTED'}; "
                f"classes executed: {', '.join(executed) or 'none'}; "
                f"classes never considered: "
                f"{len(entry.get('classes_never_considered') or [])}; "
                f"parameters {entry.get('parameters_executed', 0)}/"
                f"{entry.get('parameters_discovered', 0)} exercised")
            for parameter in (entry.get("parameters_untested") or [])[:10]:
                lines.append(f"  - untested parameter: {_line(parameter)}")
        lines.append("")
    surface = coverage.get("untested_attack_surface") or {}
    if surface:
        lines += ["### Untested attack surface", ""]
        for subject_type, items in sorted(surface.items()):
            if isinstance(items, list):
                lines.append(f"- {_line(subject_type)}: {len(items)} untested")
        lines.append("")
    for label, key in (("Inconclusive", "inconclusive"), ("Blocked", "blocked"),
                       ("Needs operator", "needs_operator")):
        entries = coverage.get(key) or []
        lines.append(f"- {label}: {len(entries)}")
        for entry in entries[:15]:
            lines.append(f"  - {_line(entry.get('subject'))} "
                         f"[{_line(entry.get('vulnerability_class'))}]: "
                         f"{_line(entry.get('reason'))}")
    manual = coverage.get("classes_without_automation") or []
    if manual:
        lines += ["", "- Classes requiring operator-led testing (no executor or oracle here): "
                  + ", ".join(_line(name) for name in manual)]
    return lines + ["", "> " + _line(coverage.get("note", "")), ""]


def _regression_lines(regression: dict) -> list:
    lines = ["## Regression history", ""]
    if regression.get("available") is False:
        return lines + [f"- Unavailable: {_line(regression.get('reason'))}", ""]
    summary = regression.get("summary") or {}
    lines.append(f"- Retests recorded: {summary.get('retests', 0)}")
    for outcome, count in sorted((summary.get("by_outcome") or {}).items()):
        lines.append(f"- {_line(outcome)}: {count}")
    for finding_id in summary.get("findings_with_regressions") or []:
        lines.append(f"- REGRESSION AFTER VERIFIED FIX: {_line(finding_id)}")
    for blocked in summary.get("blocked_retests") or []:
        lines.append(f"- BLOCKED RETEST: {_line(blocked.get('finding_id'))} — "
                     f"{_line(blocked.get('reason'))}")
    for finding_id, entries in sorted((regression.get("by_finding") or {}).items()):
        for entry in entries:
            package = entry.get("reproduction_package") or {}
            lines.append(
                f"- {_line(finding_id)} retest #{entry.get('sequence')}: "
                f"{_line(entry.get('outcome'))} ({_line(entry.get('from_status'))} -> "
                f"{_line(entry.get('to_status'))}) by {_line(entry.get('requested_by'))} "
                f"at {_line(entry.get('at'))}; scope: {_line(entry.get('scope_status'))}; "
                f"package: {_line(package.get('package_id')) or 'none'} "
                f"v{package.get('version')} ({_line(package.get('integrity'))}); "
                f"history integrity: {entry.get('history_integrity')}")
    return lines + ["", "> " + _line(summary.get("note", "")), ""]


def to_json(structured: dict) -> str:
    return json.dumps(structured, indent=2, ensure_ascii=False, sort_keys=True)


def to_markdown(structured: dict) -> str:
    rt = structured["report_type"]
    eng = structured["engagement"]
    lines = [f"# Witherhoard {rt.replace('_', ' ').title()} Report", "",
             f"**Engagement:** {eng['engagement_id']}  ",
             f"**Status:** {eng['status']}  ",
             "**Authorization reference:** [REDACTED]", ""]

    if rt == "executive":
        lines += ["## Executive summary", "", structured["executive_summary"], "",
                  f"**Overall posture:** {structured['overall_posture']}", "",
                  "## Confirmed findings by severity", ""]
        lines += [f"- {sev}: {n}" for sev, n in structured["confirmed_by_severity"].items()] or ["- none"]
        lines += ["", "## Key risks", ""]
        lines += [f"- [{r['severity']}] {r['title']} ({r['asset']})" for r in structured["key_risks"]] or ["- none"]
        headline = structured.get("coverage_headline") or {}
        if headline.get("available"):
            lines += ["", "## Testing coverage", "",
                      f"- Areas with a conclusive test: {headline.get('conclusive', 0)} of "
                      f"{headline.get('coverage_cells', 0)}",
                      f"- Areas still untested, blocked or inconclusive: "
                      f"{headline.get('gaps', 0)}",
                      "", "> " + _line(headline.get("note", ""))]
        if structured.get("regressions_detected"):
            lines += ["", "## Regressions after a verified fix", ""]
            lines += [f"- {_line(finding_id)}"
                      for finding_id in structured["regressions_detected"]]
        if structured.get("fixes_verified"):
            lines += ["", f"**Fixes verified by retest:** {structured['fixes_verified']}"]
    elif rt == "technical":
        lines += ["## Scope", "", "```json", json.dumps(structured["scope"], indent=2, sort_keys=True), "```", "",
                  "## Methodology", ""]
        lines += [f"- {step}" for step in structured["methodology"]]
        lines += ["", f"## Confirmed findings ({structured['confirmed_count']})", ""]
        for f in structured["confirmed_findings"]:
            basis = ("vault-verified evidence" if f["validation_evidence_verified"]
                     else "NOT vault-verified (predates the evidence chain or ran on embedded data)")
            lines += [f"### {_line(f['title'])}", "",
                      f"- Finding ID: {_line(f['finding_id'])}", f"- Severity: {_line(f['severity'])}",
                      f"- Vulnerability class: {_line(f['vulnerability_class'])}",
                      f"- Asset: {_line(f['asset'])} | Method: {_line(f['method'])} | Parameter: {_line(f['parameter'])}",
                      f"- Independently validated by: {_line(f['validated_by'])}",
                      f"- Validation basis: {basis}", "",
                      "#### Description", ""] + _quote(f["description"]) + ["",
                      "#### Reproduction conditions", ""]
            lines += [f"- {_line(p)}" for p in f["preconditions"]] or ["- Not recorded."]
            lines += ["", "#### Impact", ""] + _quote(f["impact"] or "Not specified.") + ["",
                      "#### Remediation (general guidance)", "",
                      "> " + (structured["remediation_guidance"].get(f["finding_id"]) or "No class-specific guidance available."),
                      "", "#### Evidence (integrity-verified)", ""]
            lines += [f"- {e['evidence_id']} — {e['type']}; SHA-256 {e['sha256']}" for e in f["evidence"]]
            lines.append("")
        unval = structured["unvalidated"]
        lines += ["## Unvalidated / candidates (NOT confirmed)", "",
                  f"- Unvalidated findings: {len(unval['unvalidated_findings'])}",
                  f"- Scanner candidates: {len(unval['candidate_observations'])}", ""]
        coverage = structured["coverage"]
        lines += ["## Coverage summary", "", f"- Hypotheses generated: {coverage['hypotheses_total']}"]
        for test_class, bucket in sorted(coverage["by_test_class"].items()):
            lines.append(f"- {test_class}: {bucket['hypotheses']} generated, {bucket['executed']} executed "
                         f"({bucket['supported']} supported, {bucket['refuted']} refuted, "
                         f"{bucket['inconclusive']} inconclusive, {bucket['blocked']} blocked)")
        lines += [f"- Endpoints never tested: {len(coverage['untested_endpoints'])}", ""]
        lines += ["## Unresolved hypotheses (NOT findings)", ""]
        for item in structured["unresolved_hypotheses"]:
            needs = ", ".join(r.get("kind", "?") for r in item["evidence_requests"]) or "none recorded"
            lines.append(f"- [{item['status']}] {_line(item['category'])} on {_line(item['target'])}: "
                         f"{_line(item['reason'])} (needs: {_line(needs)})")
        if not structured["unresolved_hypotheses"]:
            lines.append("- none")
        summary = structured["execution_summary"]
        lines += ["", "## Execution summary", ""]
        lines += [f"- {e['kind']} / {e['status']}: {e['count']}" for e in summary["by_kind_and_status"]] or ["- no executions"]
        for pending in summary["awaiting_operator_reconciliation"]:
            lines.append(f"- AWAITING OPERATOR: {pending['execution_id']} ({pending['tool_id']}, {pending['status']})")
        lines.append("")
        lines += _granular_coverage_lines(structured.get("granular_coverage") or {})
        lines += _artifact_inventory_lines(structured.get("artifact_inventory") or {})
        lines += _completeness_lines(structured.get("evidence_completeness") or {})
        lines += _reproduction_lines(structured.get("reproduction_packages") or {})
        lines += _validation_history_lines(structured.get("validation_history") or {})
        lines += _regression_lines(structured.get("regression_history") or {})
    elif rt == "attack_surface":
        surface = structured["surface"]
        for key in ("hosts", "services", "endpoints", "routes", "parameters", "technologies"):
            lines += [f"## {key.title()} ({len(surface[key])})", ""]
            lines += [f"- {item['key']} ({item['trust']})" for item in surface[key][:50]]
            lines.append("")
        lines += ["> " + surface["coverage_note"], ""]
    elif rt == "tool_execution":
        lines += [f"- Candidates generated: {structured['candidates_generated']}",
                  f"- Findings confirmed: {structured['findings_confirmed']}", "", "## Tools", ""]
        for tool, counts in structured["tool_execution"]["by_tool"].items():
            lines.append(f"- {tool}: detected={counts['detected']} candidates={counts['candidates']} "
                         f"errors={counts['errors']}")
    elif rt == "evidence_package":
        lines += ["## Evidence packages", ""]
        for pkg in structured["packages"]:
            lines.append(f"- {pkg['finding_id']}: {len(pkg['evidence'])} evidence item(s), "
                         f"{len(pkg['validation_records'])} validation record(s)")
        lines.append("")
        lines += _artifact_inventory_lines(structured.get("artifact_inventory") or {})
        lines += ["## Logical artifact paths", ""]
        for finding_id, manifest in sorted((structured.get("finding_manifests") or {}).items()):
            if manifest.get("available") is False:
                lines.append(f"- {_line(finding_id)}: unavailable "
                             f"({_line(manifest.get('reason'))})")
                continue
            lines.append(f"- {_line(finding_id)} -> {_line(manifest.get('logical_path'))} "
                         f"({manifest.get('artifact_count', 0)} artifact(s))")
            for category, entries in sorted(
                    (manifest.get("artifacts_by_category") or {}).items()):
                for entry in entries:
                    lines.append(f"  - [{_line(category)}] "
                                 f"{_line(entry.get('logical_path') or entry.get('display_name'))}"
                                 f" — {_line(entry.get('collection_status'))}"
                                 f", integrity: {entry.get('integrity_verified')}")
        lines.append("")
        lines += _completeness_lines(structured.get("evidence_completeness") or {})
        lines += _reproduction_lines(structured.get("reproduction_packages") or {})
        lines += _validation_history_lines(structured.get("validation_history") or {})
        lines += _regression_lines(structured.get("regression_history") or {})
    elif rt == "coverage":
        lines += _granular_coverage_lines(structured.get("granular_coverage") or {})
        hypothesis = structured.get("hypothesis_coverage") or {}
        lines += ["## Planner coverage (hypotheses)", ""]
        for test_class, bucket in sorted((hypothesis.get("by_test_class") or {}).items()):
            lines.append(f"- {_line(test_class)}: {bucket['hypotheses']} generated, "
                         f"{bucket['executed']} executed ({bucket['supported']} supported, "
                         f"{bucket['refuted']} refuted, {bucket['inconclusive']} inconclusive, "
                         f"{bucket['blocked']} blocked)")
        lines += [f"- Endpoints never targeted by a hypothesis: "
                  f"{len(hypothesis.get('untested_endpoints') or [])}", ""]
        lines += _completeness_lines(structured.get("evidence_completeness") or {})
        lines += _regression_lines(structured.get("regression_history") or {})

    lines += ["", "## Limitations", ""]
    lines += [f"- {lim}" for lim in structured.get("limitations", [])]
    return "\n".join(lines)


def to_html(structured: dict) -> str:
    rendered = html.escape(to_markdown(structured))
    return ("<!doctype html><html><head><meta charset=\"utf-8\">"
            "<title>Witherhoard Report</title></head><body><pre>" + rendered + "</pre></body></html>")


def to_sarif(structured: dict) -> dict:
    results = []
    for f in structured.get("confirmed_findings", []):
        results.append({
            "ruleId": f.get("vulnerability_class") or "finding",
            "level": _SARIF_LEVEL.get(f["severity"], "warning"),
            "message": {"text": f["title"]},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["asset"]}}}],
            "properties": {"finding_id": f["finding_id"], "validated_by": f["validated_by"],
                           "validation_records": f["validation_records"]},
        })
    return {
        "version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "Witherhoard",
                                      "informationUri": "https://github.com/TrKGOD/witherhoard",
                                      "rules": []}},
                  "results": results}],
    }
