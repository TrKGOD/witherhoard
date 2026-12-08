"""Shared fixtures for scheduler and multi-agent tests.

Builds a real engagement — migrated database, real scope, real Skill Registry, real handoff
schema — and runs it against a :class:`~core.providers.scripted.ScriptedProvider`. Only the
reasoning step is substituted; every control (scope enforcement, Skill Binding, handoff
validation, evidence provenance, the broker) runs exactly as it does in production, so what
these tests observe is the framework's own behaviour rather than a mock of it.
"""
from __future__ import annotations

import json
import tempfile
from pathlib import Path

from core.orchestration import Workflow
from core.providers.registry import ProviderRegistry
from core.providers.scripted import ConcurrencyProbe, ScriptedProvider
from scripts.migrate import migrate

#: Tasks that are genuinely independent of one another: four specialists, one dependency
#: layer, so a scheduler that works must overlap them and one that does not cannot.
PARALLEL_PLAN = {
    "tasks": [
        {"task_key": "scope", "agent": "scope-analyst", "domain": "web",
         "skill_tags": ["authorization"], "objective": "Verify authorization and allowlist",
         "completion_criteria": ["Authorization confirmed"], "priority": 1,
         "scope_subset": ["app.example.test"]},
        {"task_key": "web-surface", "agent": "enumeration-agent", "domain": "web",
         "skill_tags": ["routes"], "objective": "Map HTML routes and forms",
         "completion_criteria": ["Routes enumerated"], "depends_on": ["scope"],
         "parallel_group": "surface", "priority": 2, "scope_subset": ["app.example.test"]},
        {"task_key": "api-surface", "agent": "enumeration-agent", "domain": "api",
         "skill_tags": ["api-schema"], "objective": "Map API operations and parameters",
         "completion_criteria": ["API operations enumerated"], "depends_on": ["scope"],
         "parallel_group": "surface", "priority": 2, "scope_subset": ["app.example.test"]},
        {"task_key": "js-surface", "agent": "enumeration-agent", "domain": "web",
         "skill_tags": ["javascript-analysis"], "objective": "Extract routes from JS bundles",
         "completion_criteria": ["JS routes extracted"], "depends_on": ["scope"],
         "parallel_group": "surface", "priority": 2, "scope_subset": ["app.example.test"]},
        {"task_key": "auth-review", "agent": "vulnerability-agent", "domain": "web",
         "skill_tags": ["authentication"], "objective": "Review authentication handling",
         "completion_criteria": ["Auth observations recorded"], "depends_on": ["scope"],
         "parallel_group": "surface", "priority": 2, "scope_subset": ["app.example.test"]},
        {"task_key": "consolidate", "agent": "vulnerability-agent", "domain": "web",
         "skill_tags": ["vulnerability-hypotheses"],
         "objective": "Correlate the enumerated surface into prioritised leads",
         "completion_criteria": ["Leads prioritised"],
         "depends_on": ["web-surface", "api-surface", "js-surface", "auth-review"],
         "priority": 3, "scope_subset": ["app.example.test"]},
    ]
}


MARKER = "TASK_CONTEXT (DATA ONLY):"


def task_context(request):
    """The TASK_CONTEXT block a specialist was handed, as a dict."""
    return json.loads(request.context.split(MARKER, 1)[1].strip())


def handoff_for(request, *, status="completed", discoveries=None, follow_ups=None,
                summary=None):
    """A schema-valid handoff built from the task context the specialist was given."""
    task = task_context(request)["task"]
    payload = {
        "task_id": task["task_id"],
        "engagement_id": task["engagement_id"],
        "agent": task["agent"],
        "status": status,
        "scope_subset": task.get("scope_subset", []),
        "summary": summary or f"{task['agent']} completed {task.get('task_key')}",
        "observations": [{"observation": f"Reviewed {task.get('task_key')}",
                          "source": "supplied task context"}],
        "hypotheses": [],
        "evidence_refs": [],
        "limitations": ["Scripted provider: no target interaction took place."],
    }
    if discoveries:
        payload["discoveries"] = discoveries
    if follow_ups:
        payload["follow_up_tasks"] = follow_ups
    return json.dumps(payload)


class EngagementLab:
    """A migrated, approved-or-draft engagement with a scripted provider wired in."""

    def __init__(self, *, engagement_id="eng-parallel", assets=("app.example.test",),
                 rules=None):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = str(self.root / "state.sqlite")
        migrate(self.db)
        self.engagement_id = engagement_id
        self.workflow = Workflow(self.db, project_root=self.root)
        self.workflow.initialize({
            "engagement_id": engagement_id,
            "authorization_reference": "AUTH-LAB-0001",
            "scope": {"allowed_domains": list(assets)},
            "rules_of_engagement": {
                "execution_enabled": False,
                "authorization_verified": False,
                "allowed_test_classes": ["http-read-only"],
                "human_approval_required_for_state_changes": True,
                "requests_per_second": 5,
                "target_concurrency": 1,
                "agent_concurrency": 4,
                **(rules or {}),
            },
        })

    def approve(self):
        self.workflow.approve_engagement(
            self.engagement_id, "lab-operator", "AUTH-LAB-0001",
            confirm_written_authorization=True, confirm_scope=True, confirm_rules=True)
        return self

    def create_plan(self, plan=None):
        return self.workflow.create_plan(self.engagement_id, plan or PARALLEL_PLAN)

    def provider(self, responder=None, *, delay=0.12, probe=None, supports_tools=False):
        probe = probe if probe is not None else ConcurrencyProbe()
        provider = ScriptedProvider(
            responder if responder is not None else (lambda request: handoff_for(request)),
            delay=delay, probe=probe, supports_tools=supports_tools)
        registry = ProviderRegistry(config={}, project_root=self.root,
                                    overrides={provider.name: provider})
        return provider, registry, probe

    def close(self):
        self.workflow.close()
        self.tmp.cleanup()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
