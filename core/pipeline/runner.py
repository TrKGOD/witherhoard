"""One coherent investigative lifecycle.

    OBSERVATION            guarded same-origin discovery through the broker  -> graph (observed trust)
    -> HYPOTHESIS          planner candidate generation from graph facts
    -> PRIORITISATION      transparent scoring
    -> POLICY              deterministic validator (scope, identity, test class, state change)
    -> TOOL SELECTION      registry + execution-profile policy (RESTRICTED never auto-selected)
    -> AUTHORIZED EXECUTION broker only; every request is a ledger execution with linked evidence
    -> EVIDENCE            vault, SHA-256, engagement- and execution-linked
    -> INDEPENDENT VALIDATION  validation engine on vault-resolved evidence; proposer != validator
    -> GRAPH + COVERAGE    observed access, finding node, validation edges, per-class coverage
    -> RETEST              findings whose claimed fix has never been checked, through the broker
    -> NEXT CYCLE          retries only when the facts around a hypothesis changed

``AssessmentPipeline`` owns no logic of its own: it wires the existing components together and
reports the result. The planner decides *what* to test, the executor *does* it, the validator
*judges* it, and none of them can overrule the others.
"""
from __future__ import annotations

import json
import uuid
from urllib.parse import parse_qsl, urlsplit

from core.execution_ledger import ExecutionLedger
from core.graph.ingest import GraphIngestor
from core.graph.store import AttackGraph
from core.pipeline.discovery import project_discovery
from core.pipeline.executor import PipelineExecutor
from core.pipeline.identities import IdentityDirectory
from core.planner import AdaptivePlanner, PlannerBudget


class AssessmentPipeline:
    def __init__(self, workflow, engagement_id: str, identities: IdentityDirectory, *, registry=None,
                 budget: PlannerBudget | None = None, project_root=None, audit=None,
                 execution_driver=None, coverage: bool = True, retest: bool = True,
                 auth_sessions: dict | None = None):
        self.workflow = workflow
        self.engagement_id = engagement_id
        self.identities = identities
        self.budget = budget
        # Whether `run` checks claimed fixes. On by default: a `resolved` finding that was never
        # retested is the one case where retesting unasked is right, and before `core.regression
        # .stage` existed nothing in the flow ever asked, so a fix went unnoticed
        # (`docs/CAPABILITY_AUDIT.md` section 3 item 5). `retest=False` is for a caller that wants
        # the planning loop alone; `retest_findings` remains callable either way.
        self.retest_enabled = retest
        self.audit = audit or (lambda event, details: None)
        self.graph = AttackGraph(workflow.store.connection, engagement_id)
        self.ingestor = GraphIngestor(self.graph)
        self.ledger = ExecutionLedger(workflow.store.connection)
        # The granular coverage ledger is part of the ordinary entrypoint, not an opt-in a test
        # supplies: `AdaptivePlanner` has accepted one since the coverage subsystem landed, and
        # nothing in production passed it, so no real engagement ever wrote a coverage cell. Every
        # call into it goes through the planner's `_coverage_call`, which records a bookkeeping
        # failure and never costs the engagement a test or an outcome. `coverage=False` is for a
        # caller that genuinely wants the planner's older, per-test-class view alone.
        # Imported here, not at module scope: `core.coverage.model` reads this package's own
        # strategy registry, so a top-level import would close a cycle through
        # `core.pipeline.__init__`. `core.planner.loop` defers its coverage imports for the
        # same reason.
        from core.coverage.store import CoverageLedger

        self.coverage_ledger = (
            CoverageLedger(workflow.store.connection, engagement_id, graph=self.graph,
                           audit=lambda event, details: self.audit(event, details))
            if coverage else None)
        # ``execution_driver`` is optional: without one, reflection stops at established markup
        # injection, because nothing has observed execution.
        self.executor = PipelineExecutor(workflow, engagement_id, self.graph, identities,
                                         registry=registry, project_root=project_root,
                                         audit=self.audit, execution_driver=execution_driver,
                                         auth_sessions=auth_sessions)

    # -- observation ---------------------------------------------------------------------------------
    def observe(self, report: dict, *, origin: str) -> dict:
        """Project an existing discovery report into the graph."""
        return project_discovery(self.ingestor, report, origin=origin)

    def reconnaissance(self, domain: str, *, config=None, capability_runner=None,
                      run_planner: bool = False) -> dict:
        """Run the integrated recon subsystem as a normal, auditable recon-agent task.

        Tool execution still passes through CapabilityRunner, the engagement policy,
        container isolation and egress attestation. This method creates the scoped task
        but never approves or widens an engagement.
        """
        from core.recon.pipeline import ReconConfig, ReconnaissancePipeline
        from core.tools.runner import CapabilityRunner

        parsed = urlsplit(domain if "://" in str(domain) else "https://" + str(domain))
        if not parsed.hostname:
            raise ValueError("Reconnaissance requires a valid domain")
        root_url = f"https://{parsed.hostname.lower().rstrip('.')}"
        subset = self.executor._scope_subset(root_url)
        if not subset:
            raise ValueError("Reconnaissance root is not covered by an explicit engagement asset")
        task_key = "recon-pipeline-" + uuid.uuid4().hex[:10]
        created = self.workflow.create_plan(self.engagement_id, {"tasks": [{
            "task_key": task_key, "agent": "recon-agent",
            "objective": "Run scope-aware integrated reconnaissance for " + parsed.hostname,
            "completion_criteria": ["Collect scoped asset and endpoint intelligence with provenance"],
            "scope_subset": subset, "domain": "web",
            "skill_tags": ["reconnaissance", "passive-recon"],
            "active_testing": True,
        }]})
        task_id = created[0]["task_id"]
        self.workflow.start_task(task_id, model="deterministic-reconnaissance")
        try:
            runner = capability_runner or CapabilityRunner(
                self.workflow, self.engagement_id, project_root=self.workflow.project_root,
                audit=self.audit)
            recon = ReconnaissancePipeline(
                runner, self, config=config if isinstance(config, ReconConfig)
                else ReconConfig(**(config or {})), audit=self.audit)
            report = recon.run(parsed.hostname, task_id=task_id, run_planner=False)
            evidence_ref_set = set(report.get("evidence_refs") or [])
            for tool_result in report.get("tools", []):
                evidence_ref_set.update(tool_result.get("evidence_refs") or [])
                for run in tool_result.get("runs", []):
                    detail = run.get("detail") or {}
                    evidence = detail.get("evidence") or {}
                    if isinstance(evidence, dict) and evidence.get("evidence_id"):
                        evidence_ref_set.add(evidence["evidence_id"])
            evidence_refs = sorted(evidence_ref_set)
            report["evidence_refs"] = evidence_refs
            ran_any = any(tool_result.get("ran") for tool_result in report.get("tools", []))
            handoff_status = "completed" if ran_any else "needs_operator"
            self.workflow.accept_handoff(task_id, {
                "task_id": task_id, "engagement_id": self.engagement_id,
                "agent": "recon-agent", "status": handoff_status,
                "scope_subset": subset,
                "summary": (f"Reconnaissance discovered {len(report.get('assets', []))} in-scope "
                            f"asset(s), {len(report.get('live_urls', []))} current URL(s), and "
                            f"{len(report.get('historical_urls', []))} historical URL(s)."),
                "observations": [], "hypotheses": [], "evidence_refs": evidence_refs,
                "limitations": report.get("limitations", []),
                "next_steps": ["Review scope-filtered endpoint leads and run the adaptive planner."]
            })
        except Exception as exc:
            self.workflow.store.update_task(
                task_id, "failed", {"reconnaissance_error": type(exc).__name__})
            raise
        if run_planner:
            report["planner"] = (self.run() if report.get("planner_input_ready")
                                 else {"status": "skipped_no_actionable_surface"})
        report["task_id"] = task_id
        return report

    def discover(self, url: str, *, max_pages: int = 10, max_depth: int = 2,
                 identity: str | None = None, auth_identity_id: str | None = None,
                 auth_session_id: str | None = None) -> dict:
        """Run brokered same-origin discovery, optionally under one pre-authorized identity."""
        from scripts.active_surface import run_discovery      # imported late: the runner pulls in the broker
        parsed = urlsplit(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        subset = self.executor._scope_subset(url)
        if not subset:
            raise ValueError("The discovery target is not covered by an explicit engagement asset")
        secret_headers = None
        authorized_identities = set()
        identity_fields = {}
        rules_row = self.workflow.store.connection.execute(
            "SELECT rules_json FROM engagements WHERE engagement_id=?", (self.engagement_id,)
        ).fetchone()
        rules = json.loads(rules_row["rules_json"])
        approved_identities = set(rules.get("authorized_identity_ids") or [])
        if identity is not None:
            if identity not in self.identities.known():
                raise ValueError("Unknown configured identity: " + identity)
            if identity not in approved_identities:
                raise ValueError("Identity is not pre-authorized by this engagement: " + identity)
            secret_headers = self.identities.secret_headers(identity)
            authorized_identities.add(identity)
        if bool(auth_identity_id) != bool(auth_session_id):
            raise ValueError("Authenticated discovery requires both auth_identity_id and auth_session_id")
        if auth_identity_id:
            if auth_identity_id not in approved_identities:
                raise ValueError("Authentication identity is not pre-authorized by this engagement")
            authorized_identities.add(auth_identity_id)
            identity_fields.update({
                "auth_identity_id": auth_identity_id,
                "auth_session_id": auth_session_id,
            })
        if auth_identity_id and identity and identity != auth_identity_id:
            raise ValueError("A discovery task cannot mix a header identity with a different session identity")
        if auth_identity_id:
            identity = auth_identity_id
            secret_headers = None  # the encrypted session is the sole credential source for this identity
        if auth_identity_id and identity and identity != auth_identity_id:
            raise ValueError("A discovery task cannot mix a header identity with a different session identity")
        if auth_identity_id:
            identity = auth_identity_id
            secret_headers = None  # the encrypted session is the sole credential source for this identity
        if authorized_identities:
            identity_fields["authorized_identity_ids"] = sorted(authorized_identities)
        created = self.workflow.create_plan(self.engagement_id, {"tasks": [{
            "task_key": "pipeline-discovery-" + uuid.uuid4().hex[:10], "agent": "recon-agent",
            "objective": "Same-origin surface discovery for " + origin,
            "completion_criteria": ["Surface mapped through the broker with evidence"],
            "scope_subset": subset, "domain": "web", "skill_tags": ["passive-recon"],
            "active_testing": True, **identity_fields}]})
        task_id = created[0]["task_id"]
        self.workflow.start_task(task_id, model="deterministic-pipeline")
        try:
            report = run_discovery(self.workflow.store.db_path, self.engagement_id, task_id, url,
                                   max_pages=max_pages, max_depth=max_depth,
                                   secret_headers=secret_headers, identity_label=identity,
                                   project_root=self.executor.project_root)
        except Exception as exc:
            self.workflow.store.update_task(task_id, "failed", {"discovery_error": type(exc).__name__})
            raise
        projected = project_discovery(self.ingestor, report, origin=origin)
        try:
            self.workflow.accept_handoff(task_id, {
                "task_id": task_id, "engagement_id": self.engagement_id, "agent": "recon-agent",
                "status": "completed" if report.get("pages_fetched", 0) > 0 else "blocked",
                "scope_subset": subset, "summary": f"Mapped {projected['endpoints']} endpoint(s).",
                "observations": [], "hypotheses": [], "evidence_refs": list(report.get("evidence_refs", [])),
                "limitations": ["Static, same-origin GET/OPTIONS discovery only."] + (["Discovery was partial; inspect blocked_requests and observations."] if report.get("status") == "partial" else [])})
        except Exception as exc:  # noqa: BLE001 - the task must not stay 'running'; the reason is recorded
            self.audit("pipeline.discovery_handoff_rejected", {"task_id": task_id, "reason": str(exc)[:200]})
            self.workflow.store.update_task(task_id, "failed", {"handoff_error": str(exc)[:200]})
        return {"report": report, "projected": projected, "task_id": task_id, "identity": identity}

    def discover_browser(self, url: str, *, max_pages: int = 10, max_requests: int = 200,
                         identity: str | None = None, auth_identity_id: str | None = None,
                         auth_session_id: str | None = None) -> dict:
        """Explore a SPA with Playwright while routing every HTTP request through the broker."""
        from core.active_executor import ActiveExecutionError, _is_sensitive_name
        from core.browser import BrowserBudget, BrowserIntelligenceRunner, ChallengeRequired, OriginScope
        from core.browser.scope import _origin as canonical_browser_origin
        from core.browser.playwright_driver import PlaywrightBrowserDriver
        from scripts.active_surface import _request
        parsed = urlsplit(url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        subset = self.executor._scope_subset(url)
        if not subset:
            raise ValueError("The browser target is not covered by an explicit engagement asset")
        secret_headers = None
        authorized_identities = set()
        identity_fields = {}
        rules_row = self.workflow.store.connection.execute(
            "SELECT rules_json FROM engagements WHERE engagement_id=?", (self.engagement_id,)
        ).fetchone()
        rules = json.loads(rules_row["rules_json"])
        approved_identities = set(rules.get("authorized_identity_ids") or [])
        if identity is not None:
            if identity not in self.identities.known():
                raise ValueError("Unknown configured identity: " + identity)
            if identity not in approved_identities:
                raise ValueError("Identity is not pre-authorized by this engagement: " + identity)
            secret_headers = self.identities.secret_headers(identity)
            authorized_identities.add(identity)
        if bool(auth_identity_id) != bool(auth_session_id):
            raise ValueError("Authenticated browser discovery requires both auth_identity_id and auth_session_id")
        if auth_identity_id:
            if auth_identity_id not in approved_identities:
                raise ValueError("Authentication identity is not pre-authorized by this engagement")
            authorized_identities.add(auth_identity_id)
            identity_fields.update({
                "auth_identity_id": auth_identity_id,
                "auth_session_id": auth_session_id,
            })
        if authorized_identities:
            identity_fields["authorized_identity_ids"] = sorted(authorized_identities)
        created = self.workflow.create_plan(self.engagement_id, {"tasks": [{
            "task_key": "pipeline-browser-discovery-" + uuid.uuid4().hex[:10],
            "agent": "recon-agent", "objective": "Brokered browser surface discovery for " + origin,
            "completion_criteria": ["Browser routes and network endpoints mapped with broker evidence"],
            "scope_subset": subset, "domain": "web", "skill_tags": ["passive-recon"],
            "active_testing": True, **identity_fields}]})
        task_id = created[0]["task_id"]
        self.workflow.start_task(task_id, model="deterministic-browser-pipeline")
        scope_row = self.workflow.store.connection.execute(
            "SELECT scope_json FROM engagements WHERE engagement_id=?", (self.engagement_id,)
        ).fetchone()
        # Browser navigation is deliberately narrower than the engagement/task scope: one exact origin.
        browser_scope = OriginScope(json.loads(scope_row["scope_json"]), [canonical_browser_origin(url)])

        def broker_fetch(target: str, method: str) -> dict:
            if method not in {"GET", "OPTIONS"}:
                raise ActiveExecutionError("Browser discovery is GET/OPTIONS-only")
            try:
                query_pairs = parse_qsl(
                    urlsplit(target).query, keep_blank_values=True, max_num_fields=100
                )
            except ValueError as exc:
                raise ActiveExecutionError("Browser request exceeds the bounded query-field limit") from exc
            if any(_is_sensitive_name(name) for name, _ in query_pairs):
                raise ActiveExecutionError("Browser request with sensitive query keys is blocked; use scoped headers")
            return _request(
                self.executor, self.engagement_id, task_id, target,
                "Brokered Playwright browser discovery", method=method,
                secret_headers=secret_headers, identity_label=identity,
            )

        driver = PlaywrightBrowserDriver(
            browser_scope, timeout_ms=15000, request_handler=broker_fetch,
            max_requests=max_requests,
        )
        try:
            browser_runner = BrowserIntelligenceRunner(
                driver, browser_scope,
                budget=BrowserBudget(max_pages=max_pages, max_requests=max_requests, max_failures=10),
                identity=identity, audit=self.audit,
            )
            try:
                report = browser_runner.explore([url])
            except ChallengeRequired:
                # Preserve the engine's pause semantics while returning a useful blocked handoff.
                report = browser_runner._report(
                    [url], len(browser_runner.coverage.visited_routes), True
                )
        except Exception as exc:
            self.workflow.store.update_task(task_id, "failed", {"browser_discovery_error": type(exc).__name__})
            raise
        finally:
            driver.close()

        # Adapt the browser engine's normalized report into the common graph-ingestion contract.
        network_endpoints = report.get("network_endpoints", [])
        projected_report = {
            "observed_endpoints": sorted({origin + item["template"] for item in report.get("routes", [])}),
            "inferred_javascript_endpoints": [],
            "api_operations": [
                {"url": origin + item["path_template"], "method": item["method"],
                 "parameters": [{"name": name, "in": "query"} for name in item.get("query_param_names", [])]}
                for item in network_endpoints
            ],
            "endpoint_parameters": [
                {"url": item["origin"] + item["path_template"], "method": item["method"],
                 "parameter_names": item.get("query_param_names", []), "trust": "observed"}
                for item in network_endpoints if item.get("query_param_names")
            ],
            "observations": [
                {"type": "form-observed", "url": origin + form["action_template"],
                 "method": form["method"],
                 "parameter_names": [field.get("name") for field in form.get("fields", [])
                                     if field.get("name") and not _is_sensitive_name(str(field.get("name")))]}
                for form in report.get("forms", [])
            ],
        }
        projected = project_discovery(self.ingestor, projected_report, origin=origin)
        status = "completed" if report.get("pages_visited", 0) and not report.get("challenge_required") else "blocked"
        try:
            self.workflow.accept_handoff(task_id, {
                "task_id": task_id, "engagement_id": self.engagement_id, "agent": "recon-agent",
                "status": status, "scope_subset": subset,
                "summary": f"Browser mapped {projected['endpoints']} endpoint(s).",
                "observations": [], "hypotheses": [],
                "evidence_refs": list(report.get("evidence_refs", [])),
                "limitations": [
                    "Browser HTTP traffic was routed through the scope-enforcing broker.",
                    "Only GET/OPTIONS requests were permitted; POST/PUT/PATCH/DELETE and WebSockets were blocked.",
                    "Forms were observed but never submitted; sensitive query-key requests were blocked.",
                    "Browser reachability differences are observations, not authorization findings.",
                ],
            })
        except Exception as exc:
            self.audit("pipeline.browser_discovery_handoff_rejected",
                       {"task_id": task_id, "reason": str(exc)[:200]})
            self.workflow.store.update_task(task_id, "failed", {"handoff_error": str(exc)[:200]})
        return {"report": report, "projected": projected, "task_id": task_id, "identity": identity}

    # -- investigation -------------------------------------------------------------------------------
    def _execution_status(self, hypothesis_row):
        """Ledger status behind a hypothesis: one execution, or the worst of a task's executions."""
        reference = hypothesis_row.get("last_execution_id")
        if not reference:
            return None
        try:
            if reference.startswith(("task:", "tasks:")):
                task_ids = (reference[6:].split(",") if reference.startswith("tasks:")
                            else [reference[5:]])
                statuses = [entry["status"]
                            for task_id in task_ids
                            for entry in self.ledger.list(self.engagement_id, task_id=task_id)]
                for unresolved in ("RECONCILIATION_REQUIRED", "INTERRUPTED", "RUNNING", "AUTHORIZED",
                                   "QUEUED", "CREATED"):
                    if unresolved in statuses:
                        return unresolved
                if "FAILED" in statuses:
                    return "FAILED"
                if "BLOCKED" in statuses:
                    return "BLOCKED"
                return statuses[-1] if statuses else None
            return self.ledger.get(reference, self.engagement_id)["status"]
        except Exception:  # noqa: BLE001 - an unknown reference simply has no known status
            return None

    def retest_findings(self, *, finding_ids=None, limit=None) -> dict:
        """Retest findings through the broker: the named ones, or every one that is due.

        The stage that was missing. ``RegressionTester`` could always judge a retest and
        ``PipelineExecutor.retest_probe`` could always collect the evidence for one, but nothing in
        the engagement flow asked, so the framework never noticed a fix. Built fresh per call, like
        the planner in :meth:`run`, so a scope change or a revoked approval takes effect at once.

        The stage owns no verdicts: it selects findings, the broker sends the probe, and the
        independent validator judges what comes back.
        """
        from core.regression.stage import DEFAULT_LIMIT, RetestStage

        stage = RetestStage(self.workflow.store, self.engagement_id, self.executor,
                            coverage_ledger=self.coverage_ledger, audit=self.audit)
        return stage.run(finding_ids=finding_ids,
                         limit=DEFAULT_LIMIT if limit is None else limit)

    def run(self) -> dict:
        """Reconcile anything a previous process left half-done, then run the planning loop."""
        reconciled = self.ledger.reconcile_stale(engagement_id=self.engagement_id)
        # A fresh planner each run: it re-reads the engagement's status and rules, so a pause or a
        # revoked approval takes effect immediately.
        planner = AdaptivePlanner(
            self.workflow.store, self.engagement_id, self.graph, executor=self.executor, budget=self.budget,
            audit=self.audit, require_validation_record=True, execution_status=self._execution_status,
            coverage_ledger=self.coverage_ledger)
        report = planner.run()
        report["reconciled_executions"] = reconciled
        report["pending_operator_reconciliation"] = [
            {"execution_id": e["execution_id"], "status": e["status"], "tool_id": e["tool_id"]}
            for e in self.ledger.pending_reconciliation(self.engagement_id)]
        # After the loop, never during it: a retest judges a finding the loop may just have
        # produced, and the planner's own cycle has nothing to do with remediation. A bookkeeping
        # failure here must not lose the planner's report, so the reason is recorded and returned
        # rather than raised -- the same rule the coverage ledger follows.
        if self.retest_enabled:
            try:
                report["retests"] = self.retest_findings()
            except Exception as exc:  # noqa: BLE001 - the planning result is not forfeit
                self.audit("pipeline.retest_stage_failed", {"reason": str(exc)[:200]})
                report["retests"] = {"ran": False, "reason": str(exc)[:200]}
        report["executions_by_status"] = self._execution_counts()
        return report

    def _execution_counts(self) -> dict:
        counts: dict = {}
        for execution in self.ledger.list(self.engagement_id):
            counts[execution["status"]] = counts.get(execution["status"], 0) + 1
        return counts
