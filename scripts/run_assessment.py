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
        result = pipeline.run()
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
        "--seed-url", action="append", required=True,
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
    parser.add_argument("--skip-retests", action="store_true")
    parser.add_argument("--out")
    args = parser.parse_args()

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
