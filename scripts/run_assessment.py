#!/usr/bin/env python3
"""Run the general-purpose adaptive assessment pipeline for an approved engagement.

All target traffic is produced by AssessmentPipeline through the existing scope-enforcing
broker. This command does not create or approve engagements and never widens their scope.
"""
from __future__ import annotations

import argparse
import json
import sys
from itertools import combinations
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from core.orchestration import Workflow
from core.pipeline import AssessmentPipeline, IdentityDirectory, compare_identity_discovery_reports
from core.planner import PlannerBudget


def _read_identities(path: str | None) -> dict:
    if not path:
        return {}
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Identity file must contain a JSON object mapping identity IDs to header/env-name mappings")
    return data


def run_assessment(args) -> dict:
    project_root = Path(args.project_root).resolve()
    db_path = Path(args.db)
    if not db_path.is_absolute():
        db_path = project_root / db_path
    db_path.parent.mkdir(parents=True, exist_ok=True)

    identities = IdentityDirectory(_read_identities(args.identities_json))
    budget = PlannerBudget(
        max_cycles=args.max_cycles,
        max_tasks=args.max_tasks,
        select_per_cycle=args.select_per_cycle,
    )

    with Workflow(db_path, project_root=project_root) as workflow:
        row = workflow.store.connection.execute(
            "SELECT status, rules_json FROM engagements WHERE engagement_id=?",
            (args.engagement_id,),
        ).fetchone()
        if row is None:
            raise ValueError("Unknown engagement: " + args.engagement_id)
        rules = json.loads(row["rules_json"])
        if (row["status"] != "active" or rules.get("execution_enabled") is not True
                or rules.get("authorization_verified") is not True):
            raise ValueError(
                "Engagement must already be approved and active; this command never approves or activates it"
            )

        pipeline = AssessmentPipeline(
            workflow,
            args.engagement_id,
            identities,
            budget=budget,
            project_root=project_root,
            retest=not args.skip_retests,
            auth_sessions=(
                {args.auth_identity_id: args.auth_session_id}
                if getattr(args, "auth_identity_id", None) else {}
            ),
        )
        selected_identities = args.identity or [None]
        if len(selected_identities) != len(set(selected_identities)):
            raise ValueError("--identity values must be unique")
        if any(identity not in identities.known() for identity in selected_identities if identity is not None):
            raise ValueError("Every --identity must exist in --identities-json")
        approved_identities = set(rules.get("authorized_identity_ids") or [])
        if any(identity not in approved_identities for identity in selected_identities if identity is not None):
            raise ValueError("Every --identity must already be authorized by the engagement control plane")
        discoveries = []
        if len(selected_identities) > 10:
            raise ValueError("At most 10 identities may be compared in one engagement run")
        for identity_a, identity_b in combinations(
            [identity for identity in selected_identities if identity is not None], 2
        ):
            if not identities.distinct(identity_a, identity_b):
                raise ValueError(
                    f"Identities {identity_a!r} and {identity_b!r} share an environment-variable credential reference"
                )
        by_identity = {}
        for identity in selected_identities:
            by_identity[identity] = []
            for seed_url in args.seed_url:
                auth_identity_id = getattr(args, "auth_identity_id", None)
                auth_session_id = getattr(args, "auth_session_id", None)
                run = pipeline.discover(
                    seed_url, max_pages=args.max_pages, max_depth=args.max_depth, identity=identity,
                    auth_identity_id=auth_identity_id, auth_session_id=auth_session_id,
                ) if not args.browser else pipeline.discover_browser(
                    seed_url, max_pages=args.max_pages, max_requests=args.browser_max_requests,
                    identity=identity, auth_identity_id=auth_identity_id, auth_session_id=auth_session_id,
                )
                discoveries.append(run)
                by_identity[identity].append(run["report"])
        comparisons = []
        named = [(identity, reports) for identity, reports in by_identity.items() if identity is not None]
        for (identity_a, reports_a), (identity_b, reports_b) in combinations(named, 2):
            for report_a, report_b in zip(reports_a, reports_b):
                comparisons.append(compare_identity_discovery_reports(
                    identity_a, report_a, identity_b, report_b
                ))
        recon_report = None
        if args.recon_domain:
            from core.recon.pipeline import ReconConfig
            from core.tools.runner import CapabilityRunner
            capability_runner = None
            if args.recon_worker_image:
                from core.workers.backends import ContainerWorkerBackend
                if not args.recon_egress_network:
                    raise ValueError("--recon-egress-network is required with --recon-worker-image")
                backend = ContainerWorkerBackend(
                    args.recon_worker_image, egress_network=args.recon_egress_network,
                    require_pinned_image=True, audit=pipeline.audit)
                backend.preflight()
                backend.verify_image()
                capability_runner = CapabilityRunner(
                    workflow, args.engagement_id, project_root=project_root,
                    backend=backend, audit=pipeline.audit)
            recon_config = ReconConfig(
                passive_only=args.recon_passive_only,
                max_concurrency=args.recon_concurrency,
                request_timeout_seconds=args.recon_timeout,
                rate_limit_per_second=args.recon_rate_limit,
                max_hosts=args.recon_max_hosts,
                max_probe_hosts=args.recon_max_probe_hosts,
                probe_discovered_subdomains=args.recon_probe_subdomains,
                max_urls=args.recon_max_urls,
                max_crawl_depth=args.recon_depth,
                max_pages=args.recon_max_pages,
                max_requests=args.recon_max_requests,
                historical_url_collection=not args.recon_no_history,
                javascript_crawling=not args.recon_no_js,
                enabled_tools=tuple(item.strip() for item in args.recon_tools.split(",") if item.strip())
                if args.recon_tools else ReconConfig().enabled_tools,
            )
            recon_report = pipeline.reconnaissance(
                args.recon_domain, config=recon_config, capability_runner=capability_runner)
        if args.seed_url or (recon_report and recon_report.get("planner_input_ready")):
            result = pipeline.run()
            result["assessment_status"] = "completed"
        else:
            result = {"status": "completed", "assessment_status": "skipped_no_actionable_surface",
                      "results": []}
        result["reconnaissance"] = recon_report
        result["discovery_runs"] = discoveries
        result["identity_surface_comparisons"] = comparisons
        result["engagement_id"] = args.engagement_id
        return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", default=".local/state.sqlite3")
    parser.add_argument("--project-root", default=str(ROOT))
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument(
        "--seed-url", action="append", default=[],
        help="In-scope seed URL; repeat for multiple explicitly authorized application entrypoints",
    )
    parser.add_argument("--identities-json", help="Optional JSON file containing identity -> header -> environment-variable mappings")
    parser.add_argument("--identity", action="append", help="Pre-authorized identity ID from --identities-json; repeat to compare identities")
    parser.add_argument("--auth-identity-id", help="Pre-authorized identity ID with an encrypted session created by scripts/auth.py")
    parser.add_argument("--auth-session-id", help="Opaque encrypted-session ID; never pass credential material here")
    parser.add_argument("--max-pages", type=int, default=10)
    parser.add_argument("--browser", action="store_true", help="Use broker-backed Playwright SPA discovery")
    parser.add_argument("--browser-max-requests", type=int, default=200)
    parser.add_argument("--max-depth", type=int, default=2)
    parser.add_argument("--max-cycles", type=int, default=5)
    parser.add_argument("--max-tasks", type=int, default=20)
    parser.add_argument("--select-per-cycle", type=int, default=3)
    parser.add_argument("--recon-domain", help="Run integrated subdomain, URL and HTTP reconnaissance for an in-scope root domain")
    parser.add_argument("--recon-passive-only", action="store_true", help="Disable DNS, HTTP probing and crawling")
    parser.add_argument("--recon-tools", help="Comma-separated allowlist of reconnaissance tool IDs")
    parser.add_argument("--recon-concurrency", type=int, default=2)
    parser.add_argument("--recon-timeout", type=int, default=5)
    parser.add_argument("--recon-rate-limit", type=int, default=2)
    parser.add_argument("--recon-max-hosts", type=int, default=100)
    parser.add_argument("--recon-max-probe-hosts", type=int, default=10)
    parser.add_argument("--recon-probe-subdomains", action="store_true",
                        help="Explicitly opt in to HTTP probing discovered in-scope subdomains")
    parser.add_argument("--recon-max-urls", type=int, default=5000)
    parser.add_argument("--recon-depth", type=int, default=2)
    parser.add_argument("--recon-max-pages", type=int, default=30)
    parser.add_argument("--recon-max-requests", type=int, default=150)
    parser.add_argument("--recon-no-history", action="store_true")
    parser.add_argument("--recon-no-js", action="store_true")
    parser.add_argument("--recon-worker-image", help="Digest-pinned, pre-provisioned recon worker image")
    parser.add_argument("--recon-egress-network", help="Operator-provisioned egress allowlist network for the worker")
    parser.add_argument("--skip-retests", action="store_true")
    parser.add_argument("--out")
    args = parser.parse_args()

    if not args.seed_url and not args.recon_domain:
        parser.error("provide at least one --seed-url or --recon-domain")
    if bool(args.recon_worker_image) != bool(args.recon_egress_network):
        parser.error("--recon-worker-image and --recon-egress-network must be supplied together")
    if not 1 <= args.recon_concurrency <= 4 or not 1 <= args.recon_rate_limit <= 5:
        parser.error("--recon-concurrency must be 1..4 and --recon-rate-limit 1..5")
    if (not 1 <= args.recon_timeout <= 60 or not 1 <= args.recon_max_hosts <= 500
            or not 1 <= args.recon_max_probe_hosts <= 100):
        parser.error("--recon-timeout must be 1..60, --recon-max-hosts 1..500 and --recon-max-probe-hosts 1..100")
    if not 1 <= args.recon_max_urls <= 20000 or not 1 <= args.recon_depth <= 4:
        parser.error("--recon-max-urls must be 1..20000 and --recon-depth 1..4")
    if not 1 <= args.recon_max_pages <= 100 or not 1 <= args.recon_max_requests <= 500:
        parser.error("--recon-max-pages must be 1..100 and --recon-max-requests 1..500")
    if not 1 <= args.max_pages <= 100 or not 0 <= args.max_depth <= 4:
        parser.error("--max-pages must be 1..100 and --max-depth must be 0..4")
    if not 1 <= args.browser_max_requests <= 5000:
        parser.error("--browser-max-requests must be 1..5000")
    if bool(args.auth_identity_id) != bool(args.auth_session_id):
        parser.error("--auth-identity-id and --auth-session-id must be supplied together")
    try:
        result = run_assessment(args)
    except Exception as exc:
        print(json.dumps({"error": str(exc)}, ensure_ascii=False), file=sys.stderr)
        return 2

    rendered = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        output = Path(args.out)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
