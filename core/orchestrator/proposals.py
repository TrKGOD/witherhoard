"""Autonomous task generation: agents propose, the orchestrator decides.

A specialist that finds something outside its own task should be able to say so — the API
agent that spots an object identifier wants an authorization specialist to look at it. What it
must *not* be able to do is schedule that work itself, because then an LLM would be deciding
what runs, with what scope and against what budget.

So proposal and adjudication are separate. The specialist returns ``follow_up_tasks`` with a
justification; this adjudicator applies deterministic policy and records the verdict:

* **duplication** — the same objective against the same scope is not queued twice, whether the
  duplicate is an existing task key, an already-pending proposal, or a semantically identical
  investigation (same agent, same scope, same normalised objective).
* **dependencies** — an accepted task depends on the handoff that justified it, so it cannot
  start before the evidence it rests on exists.
* **priority** — inherited from the proposal, bounded, and used by the scheduler's queue.
* **budget** — proposals are refused when the engagement's request quota is spent, and
  counted against explicit per-engagement and per-depth ceilings.
* **compatible specialist** — the agent must exist, be allowlisted, and have a Skill that
  actually matches the proposed domain and tags. No Skill, no task.
* **authorization** — a proposal can never widen scope, grant active testing, attach an
  identity, or reference evidence the proposing handoff does not hold. A proposed task is
  passive unless an operator separately plans active work.
* **origin** — every accepted task records which task, session and agent proposed it, and
  why. Every rejected one records the reason.

Loop prevention is explicit: depth, per-engagement count, retry and budget ceilings. Autonomy
operates strictly inside deterministic policy, never above it.
"""
from __future__ import annotations

import json
import re

from core.budget import BudgetLedger
from core.execution_policy import load_limits
from core.orchestration import ALLOWED_AGENTS, _scope_assets
from core.store import new_id, utc_now
from scripts.skill_registry import load_registry, select_skills

#: Specialists that may never be proposed autonomously: active execution and reporting are
#: operator-planned stages.
NEVER_PROPOSED = frozenset({"active-testing-agent"})

#: Methodology risk classes an autonomously-created task may never be given.
#:
#: What stops a proposed task from touching the network is ``active_testing=False`` — enforced
#: by the plan schema, ``Workflow._validate_plan``, ``dispatch_task`` and the dispatcher handing
#: a passive specialist an empty tool set. The risk class describes the *methodology text*, and
#: only ``controlled_read_only_http`` denotes HTTP execution itself, so that is the one excluded
#: here. The previous filter allowed only ``passive_analysis`` and ``research_context``, which
#: made every vulnerability-class methodology unreachable: an authorization or injection
#: follow-up could not be proposed at all, defeating the purpose of autonomous generation
#: without adding a control that ``active_testing=False`` was not already providing.
FORBIDDEN_RISK_CLASSES = frozenset({"controlled_read_only_http"})
#: Hard ceilings, independent of operator configuration.
MAX_DEPTH = 3
MAX_PROPOSALS_PER_ENGAGEMENT = 25
MAX_PROPOSALS_PER_HANDOFF = 3


class ProposalError(ValueError):
    pass


def _normalise(text: str) -> str:
    """Collapse an objective to a comparable form, so near-identical asks collide."""
    return re.sub(r"[^a-z0-9]+", " ", str(text or "").lower()).strip()


class ProposalAdjudicator:
    """Deterministic accept/reject for agent-proposed tasks."""

    def __init__(self, store, engagement_id: str, *, registry=None, audit=None):
        self.store = store
        self.connection = store.connection
        self.engagement_id = engagement_id
        self._registry = registry
        self.audit = audit or (lambda event, details: None)
        row = self.connection.execute(
            "SELECT scope_json,rules_json,status FROM engagements WHERE engagement_id=?",
            (engagement_id,)).fetchone()
        if row is None:
            raise ProposalError("Unknown engagement: " + engagement_id)
        self.scope = json.loads(row["scope_json"])
        self.rules = json.loads(row["rules_json"])
        self.engagement_status = row["status"]
        self.allowed_scope = _scope_assets(self.scope)
        self.limits = load_limits(self.rules)
        self.max_total = min(int(self.rules.get("max_adaptive_followups",
                                                MAX_PROPOSALS_PER_ENGAGEMENT)),
                             MAX_PROPOSALS_PER_ENGAGEMENT)
        self.max_depth = min(int(self.rules.get("max_adaptive_followup_depth", 2)), MAX_DEPTH)

    @property
    def registry(self):
        if self._registry is None:
            self._registry = load_registry()
        return self._registry

    # -- bookkeeping -------------------------------------------------------------------
    def _record(self, proposal, *, agent, task_key, decision, reason, depth,
                origin_task_id, origin_session_id, created_task_id=None,
                justification="") -> str:
        proposal_id = new_id("prop")
        now = utc_now()
        self.connection.execute(
            """INSERT INTO task_proposals(proposal_id,engagement_id,proposed_by,origin_task_id,
               origin_session_id,task_key,agent,justification,proposal_json,depth,decision,
               decision_reason,created_task_id,decided_at,created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (proposal_id, self.engagement_id, agent, origin_task_id, origin_session_id,
             str(task_key or "<missing>"), str(proposal.get("agent") or "<missing>"),
             justification or str(proposal.get("justification") or ""),
             json.dumps(proposal, sort_keys=True, default=str), depth, decision, reason,
             created_task_id, now, now))
        self.audit("proposal." + decision,
                   {"proposal_id": proposal_id, "task_key": task_key, "reason": reason,
                    "origin_task_id": origin_task_id, "depth": depth,
                    "created_task_id": created_task_id})
        return proposal_id

    def _existing(self):
        rows = self.connection.execute(
            "SELECT task_id,agent,status,input_json FROM tasks WHERE engagement_id=?",
            (self.engagement_id,)).fetchall()
        return [{"task_id": row["task_id"], "agent": row["agent"], "status": row["status"],
                 **json.loads(row["input_json"])} for row in rows]

    def _pending_keys(self) -> set:
        rows = self.connection.execute(
            "SELECT task_key FROM task_proposals WHERE engagement_id=? AND decision='accepted'",
            (self.engagement_id,)).fetchall()
        return {row["task_key"] for row in rows}

    def _accepted_count(self) -> int:
        return self.connection.execute(
            "SELECT COUNT(*) AS n FROM task_proposals WHERE engagement_id=? AND decision='accepted'",
            (self.engagement_id,)).fetchone()["n"]

    # -- the decision ------------------------------------------------------------------
    def _reject_reason(self, proposal, handoff, existing, depth, seen_keys, budget_spent):
        """The first deterministic reason to refuse this proposal, or ``None`` to accept."""
        if not isinstance(proposal, dict):
            return "proposal_is_not_an_object"
        key = proposal.get("task_key")
        if not isinstance(key, str) or not key.strip():
            return "missing_task_key"
        if depth > self.max_depth:
            return "maximum_depth"
        agent = proposal.get("agent")
        if agent not in ALLOWED_AGENTS:
            return "agent_not_allowlisted"
        if agent in NEVER_PROPOSED:
            return "agent_cannot_be_proposed_autonomously"
        if proposal.get("active_testing") is True:
            return "a_proposal_cannot_authorize_active_testing"
        if proposal.get("auth_identity_id") or proposal.get("auth_session_id"):
            return "a_proposal_cannot_attach_an_identity"
        if proposal.get("request_files"):
            return "a_proposal_cannot_pin_request_manifests"

        existing_keys = {item.get("task_key") for item in existing}
        if key in existing_keys or key in seen_keys or key in self._pending_keys():
            return "duplicate_task_key"

        scope_subset = proposal.get("scope_subset", [])
        if not isinstance(scope_subset, list):
            return "scope_subset_must_be_an_array"
        parent_scope = set(handoff.get("scope_subset", []) or [])
        if not set(scope_subset) <= parent_scope:
            return "scope_must_be_a_subset_of_the_proposing_handoff"
        if any(asset not in self.allowed_scope for asset in scope_subset):
            return "scope_exceeds_the_engagement_allowlist"

        refs = proposal.get("evidence_refs", []) or []
        if not set(refs) <= set(handoff.get("evidence_refs", []) or []):
            return "evidence_must_come_from_the_proposing_handoff"
        try:
            self.store.validate_evidence_refs_for_engagement(self.engagement_id, refs)
        except ValueError:
            return "unknown_or_cross_engagement_evidence"

        if not proposal.get("objective") or not proposal.get("completion_criteria"):
            return "objective_and_completion_criteria_are_required"

        # Semantic duplication: the same agent asking the same question of the same assets.
        normalised = _normalise(proposal["objective"])
        for item in existing:
            if (item.get("agent") == agent
                    and _normalise(item.get("objective")) == normalised
                    and set(item.get("scope_subset", []) or []) == set(scope_subset)):
                return "an_equivalent_investigation_already_exists"

        matches = select_skills(self.registry, domain=proposal.get("domain"),
                                agent=agent, tags=proposal.get("skill_tags", []) or [])
        requested = {tag.lower() for tag in proposal.get("skill_tags", []) or []}
        matches = [item for item in matches
                   if item["risk_class"] not in FORBIDDEN_RISK_CLASSES
                   and requested.intersection(tag.lower() for tag in item["tags"])]
        if not matches:
            return "no_compatible_passive_skill_for_this_agent_domain_and_tags"

        if self._accepted_count() >= self.max_total:
            return "engagement_proposal_limit"
        if budget_spent:
            return "engagement_request_budget_is_exhausted"
        return None

    def adjudicate(self, parent_input, handoff, origin=None) -> dict:
        """Decide every proposal in one handoff. Returns accepted and rejected summaries."""
        proposals = handoff.get("follow_up_tasks", []) or []
        origin = origin or {}
        origin_task_id = origin.get("task_id")
        origin_session_id = origin.get("session_id")
        proposing_agent = origin.get("agent") or handoff.get("agent")
        if not proposals:
            return {"accepted": [], "rejected": [], "considered": 0}

        depth = int(parent_input.get("followup_depth", 0)) + 1
        parent_key = parent_input.get("task_key")
        existing = self._existing()
        remaining = BudgetLedger(self.connection).remaining(self.engagement_id, self.limits)
        budget_spent = remaining is not None and remaining <= 0

        accepted, rejected, seen = [], [], set()
        for proposal in proposals[:MAX_PROPOSALS_PER_HANDOFF]:
            reason = self._reject_reason(proposal, handoff, existing, depth, seen,
                                         budget_spent)
            key = proposal.get("task_key") if isinstance(proposal, dict) else None
            if reason:
                self._record(proposal if isinstance(proposal, dict) else {},
                             agent=proposing_agent, task_key=key, decision="rejected",
                             reason=reason, depth=depth, origin_task_id=origin_task_id,
                             origin_session_id=origin_session_id)
                rejected.append({"task_key": key, "reason": reason})
                continue
            priority = proposal.get("priority")
            input_data = {
                "task_key": key,
                "objective": proposal["objective"],
                # The new task depends on the handoff that justified it, so it cannot run
                # before that evidence exists.
                "depends_on": [parent_key] if parent_key else [],
                "scope_subset": list(proposal.get("scope_subset", [])),
                "expected_outputs": proposal.get("expected_outputs", []),
                "completion_criteria": proposal["completion_criteria"],
                "constraints": list(proposal.get("constraints", [])) + [
                    "passive analysis only", "no network requests",
                    "no shell or browser execution",
                    "follow-up proposal cannot authorize active testing"],
                "domain": proposal["domain"],
                "skill_tags": list(proposal["skill_tags"]),
                "evidence_refs": list(proposal.get("evidence_refs", [])),
                "active_testing": False,
                "request_files": [],
                "priority": priority if isinstance(priority, int) and 1 <= priority <= 5 else 4,
                # Provenance: who asked for this task and on what grounds.
                "origin": "agent_proposal",
                "origin_agent": proposing_agent,
                "origin_task_id": origin_task_id,
                "origin_session_id": origin_session_id,
                "justification": str(proposal.get("justification")
                                     or "No justification supplied by the proposing agent."),
                "parent_task_key": parent_key,
                "followup_depth": depth,
            }
            task_id = self.store.create_task(self.engagement_id, proposal["agent"], input_data)
            proposal_id = self._record(
                proposal, agent=proposing_agent, task_key=key, decision="accepted",
                reason="passed_deterministic_policy", depth=depth,
                origin_task_id=origin_task_id, origin_session_id=origin_session_id,
                created_task_id=task_id,
                justification=input_data["justification"])
            seen.add(key)
            existing.append({"task_id": task_id, "agent": proposal["agent"],
                             "status": "queued", **input_data})
            accepted.append({"task_key": key, "task_id": task_id,
                             "agent": proposal["agent"], "proposal_id": proposal_id,
                             "depth": depth, "priority": input_data["priority"]})
        self.connection.commit()
        return {"accepted": accepted, "rejected": rejected,
                "considered": len(proposals[:MAX_PROPOSALS_PER_HANDOFF]),
                "depth": depth}

    # -- reads -------------------------------------------------------------------------
    def history(self) -> list[dict]:
        rows = self.connection.execute(
            """SELECT proposal_id,proposed_by,origin_task_id,task_key,agent,justification,
                      depth,decision,decision_reason,created_task_id,created_at
               FROM task_proposals WHERE engagement_id=? ORDER BY created_at,proposal_id""",
            (self.engagement_id,)).fetchall()
        return [dict(row) for row in rows]

    def summary(self) -> dict:
        rows = self.connection.execute(
            "SELECT decision,COUNT(*) AS n FROM task_proposals WHERE engagement_id=? "
            "GROUP BY decision", (self.engagement_id,)).fetchall()
        reasons = self.connection.execute(
            "SELECT decision_reason,COUNT(*) AS n FROM task_proposals WHERE engagement_id=? "
            "AND decision='rejected' GROUP BY decision_reason", (self.engagement_id,)).fetchall()
        return {"by_decision": {row["decision"]: row["n"] for row in rows},
                "rejection_reasons": {row["decision_reason"]: row["n"] for row in reasons}}


def make_handoff_hook(engagement_id, *, audit=None):
    """Build an ``on_handoff`` callable for the scheduler that adjudicates proposals.

    The returned hook runs on a scheduler worker thread and is handed that worker's own
    ``Workflow``, so it never opens a second connection to the database the worker is already
    writing to.
    """

    def hook(workflow, task_input, handoff, origin):
        adjudicator = ProposalAdjudicator(
            workflow.store, engagement_id,
            audit=audit or (lambda event, details: workflow.store.append_audit(
                engagement_id, "orchestrator", event, details)))
        return adjudicator.adjudicate(task_input, handoff, origin)

    return hook
