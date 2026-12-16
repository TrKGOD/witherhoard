#!/usr/bin/env python3
"""Run the operator-facing adaptive assessment pipeline for an approved engagement.

This command does not create or approve an engagement. The operator must first initialize
and explicitly approve the engagement through the existing workflow controls. All target
HTTP requests remain brokered, scoped, rate-limited and evidence-backed.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.orchestration import Workflow, _scope_assets  # noqa: E402
from core.pipeline import AssessmentPipeline, IdentityDirectory  # noqa: E402
from core.planner import PlannerBudget  # noqa: E402


def _load_identities(path: str | None) -> IdentityDirectory:
    """Load identity -> header -> environment-variable-name mappings.

    The file contains references only. Credential values remain in the operator's environment
    and are resolved by the broker at execution time.
    """
    if not path:
        return IdentityDirectory({})
    source = Path(path).expanduser()
    try:
        value = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Cannot read identities file: {type(exc).__name__}") from exc
    if not isinstance(value, dict):
        raise ValueError("Identities file must contain a JSON object")
    return IdentityDirectory(value)


def run_assessment(args) -> dict:
    project_root = Path(args.project_root).expanduser().resolve()
    db_path = Path(args.db).expanduser()
    identities = _load_identities(args.identities)
    driver = None

    with Workflow(db_path, project_root=project_root) as workflow:
        row = workflow.store.connection.execute(
            "SELECT status,scope_json,rules_json FROM engagements WHERE engagement_id=?",
            (args.engagement_id,),
        ).fetchone()
        if row is None:
            raise ValueError(f"Unknown engagement: {args.engagement_id}")
        rules = json.loads(row["rules_json"])
        if (row["status"] != "active"
                or rules.get("execution_enabled") is not True
                or rules.get("authorization_verified") is not True):
            raise ValueError(
                "Engagement is not actively approved. Run the existing init/approve workflow first."
            )

        scope = json.loads(row["scope_json"])
        if args.browser:
            from core.browser.playwright_driver import PlaywrightExecutionDriver
            from core.browser.scope import OriginScope

            # Browser navigation is constrained by the same engagement allowlist as the broker.
            driver = PlaywrightExecutionDriver(
                OriginScope(scope, sorted(_scope_assets(scope)))
            )

        try:
            budget = PlannerBudget(
                max_cycles=args.max_cycles,
                max_tasks=args.max_tasks,
                select_per_cycle=args.select_per_cycle,
            ).validate()
            pipeline = AssessmentPipeline(
                workflow,
                args.engagement_id,
                identities,
                budget=budget,
                project_root=project_root,
                execution_driver=driver,
            )
            discovery = pipeline.discover(
                args.seed_url,
                max_pages=args.max_pages,
                max_depth=args.max_depth,
            )
            assessment = pipeline.run()
            return {
                "engagement_id": args.engagement_id,
                "seed_url": args.seed_url,
                "discovery": discovery,
                "assessment": assessment,
            }
        finally:
            if driver is not None:
                driver.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Run a brokered adaptive assessment against an approved engagement."
    )
    parser.add_argument("--db", required=True, help="Path to the engagement SQLite database")
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument("--seed-url", required=True, help="An explicitly in-scope HTTP(S) seed URL")
    parser.add_argument("--project-root", default=str(ROOT))
    parser.add_argument(
        "--identities",
        help="Optional JSON file mapping identity names to HTTP-header/environment-variable references",
    )
    parser.add_argument("--browser", action="store_true",
                        help="Enable scoped Playwright execution observation for XSS validation")
    parser.add_argument("--max-pages", type=int, default=40)
    parser.add_argument("--max-depth", type=int, default=3)
    parser.add_argument("--max-cycles", type=int, default=5)
    parser.add_argument("--max-tasks", type=int, default=40)
    parser.add_argument("--select-per-cycle", type=int, default=5)
    parser.add_argument("--out", help="Write the complete JSON result to this path")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        result = run_assessment(args)
    except Exception as exc:  # noqa: BLE001 - CLI reports failure without hiding its type
        print(f"assessment failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    rendered = json.dumps(result, indent=2, sort_keys=True, ensure_ascii=False, default=str)
    if args.out:
        destination = Path(args.out).expanduser()
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(rendered + "\n", encoding="utf-8")
        print(f"Assessment record written to {destination}")
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
