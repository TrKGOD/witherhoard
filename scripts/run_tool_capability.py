"""Run the catalogued tools that satisfy one capability, for one authorized engagement.

The third guarded entrypoint, beside `active_surface.py` (same-origin discovery) and
`active_http.py` (SHA-256-pinned read-only manifests). It exists because the tool catalog had no
caller at all: seven real adapters with real parsers that nothing could reach, which made the
registry's breadth declarative. `hooks/command_guard.py` validates this script's argv exactly as
it validates its two siblings', so a specialist still never reaches a raw binary or a shell.

What it does NOT do is decide anything. `core.tools.runner.CapabilityRunner` holds the gate
stack -- engagement authorization, the tool-execution test class, scope and egress policy on the
target, container isolation for anything that touches the network -- and this file is argument
parsing and a JSON report around it. Every refusal is reported with the reason, because a refusal
that looks like an empty result is the failure mode this report exists to avoid.

    python scripts/run_tool_capability.py --db .local/state.sqlite3 \\
        --engagement-id eng_x --task-id task_y \\
        --capability http_probing --target https://app.example.com

Output is a JSON object on stdout: one entry per tool, whether it ran, and why not if it did
not. Exit status is 0 when the run was *attempted* -- including when every tool was refused,
which is information rather than an error -- and 2 when the engagement or the target made an
attempt impossible.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from core.orchestration import Workflow                                    # noqa: E402
from core.store import StateStore                                          # noqa: E402
from core.tools.runner import CapabilityRunner, ToolRunError               # noqa: E402

#: The capabilities the catalog actually declares. A closed set, so a typo is a usage error
#: rather than a run that selects nothing and reports success.
CAPABILITIES = ("subdomain_discovery", "asset_discovery", "dns_resolution", "http_probing",
                "technology_fingerprinting", "crawling", "route_discovery",
                "content_discovery", "parameter_discovery", "vulnerability_scanning",
                "xss_testing")

PROFILES = ("passive", "safe", "active_controlled")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--db", default=".local/state.sqlite3")
    parser.add_argument("--engagement-id", required=True)
    parser.add_argument("--task-id", required=True)
    parser.add_argument("--capability", required=True, choices=CAPABILITIES)
    parser.add_argument("--target", required=True,
                        help="a URL or hostname that must already be an engagement asset")
    parser.add_argument("--max-profile", choices=PROFILES, default=None,
                        help="an additional ceiling below the engagement's own")
    parser.add_argument("--wordlist", default=None,
                        help="operator-provided; required by content-discovery tools, which "
                             "this framework ships no wordlist for")
    args = parser.parse_args()

    store = StateStore(args.db)
    try:
        workflow = Workflow(store, project_root=ROOT)
        runner = CapabilityRunner(workflow, args.engagement_id, project_root=ROOT)
        result = runner.run(args.capability, target=args.target, task_id=args.task_id,
                            max_profile=args.max_profile, wordlist=args.wordlist)
    except ToolRunError as exc:
        print(json.dumps({"refused": "run_not_attempted", "error": str(exc)}, indent=2))
        return 2
    finally:
        try:
            store.close()
        except Exception:
            pass

    print(json.dumps(result, indent=2, sort_keys=True))
    # A refusal at engagement or target level means nothing was attempted: that is an operator
    # configuration problem and deserves a non-zero status. A tool refused by the isolation gate
    # was attempted and reported, which is a result.
    return 2 if result.get("refused") else 0


if __name__ == "__main__":
    raise SystemExit(main())
