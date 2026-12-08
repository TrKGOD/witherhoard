"""The one planning contract: vocabulary in, deterministic validation out.

Three separate descriptions of a plan used to exist and disagree with one another:

* the planner *prompt*, which asked for fields such as ``limitations`` and suggested skill
  tags from memory (``scope-analysis``, ``routes``, ``javascript-analysis``);
* ``templates/plan.schema.json``, which rejected ``limitations`` outright because of
  ``additionalProperties: false``;
* the Skill Registry, whose real tag vocabulary the planner was never shown — so it guessed,
  and ``scope-analysis`` (a tag that exists nowhere) failed Skill Binding after a paid
  generation.

This module closes that gap. :func:`build_vocabulary` derives the *actual* vocabulary from the
registry — which agents exist, which domains each can work in, which tags select a skill for
that pair, and which tags are mandatory for a given kind of task. :func:`plan_feedback`
validates a plan against schema *and* registry and returns structured, per-task messages the
planner can act on, instead of one opaque string.

The gate is never relaxed to accept a non-existent Skill: feedback explains the rejection and
regeneration must satisfy the same deterministic check.
"""
from __future__ import annotations

import json
from pathlib import Path

from jsonschema import Draft202012Validator

from scripts.skill_registry import DOMAINS, load_registry, select_skills

ROOT = Path(__file__).resolve().parents[1]
PLAN_SCHEMA = json.loads((ROOT / "templates/plan.schema.json").read_text(encoding="utf-8"))
PLAN_VALIDATOR = Draft202012Validator(PLAN_SCHEMA)

#: Tags a task of a given kind must include at least one of, enforced deterministically.
#: Each entry is a *set of alternatives*: the task must carry at least one tag from every
#: requirement group listed for it. These are registry tags, verified by
#: :func:`validate_requirement_tables` at import time in the tests.
MANDATORY_TAGS = {
    # (agent, active_testing) -> list of requirement groups
    ("scope-analyst", False): [
        {"authorization", "allowlist", "exclusions", "testing-window", "engagement-rules"},
    ],
    ("recon-agent", True): [
        {"active-recon", "same-origin-crawling", "endpoint-discovery"},
    ],
    ("recon-agent", False): [
        {"passive-recon", "asset-inventory", "dns", "tls", "technology-fingerprinting"},
    ],
    ("enumeration-agent", False): [
        {"attack-surface", "routes", "parameters", "api-schema", "javascript-analysis",
         "business-logic", "trust-boundaries", "vulnerability-hypotheses", "roles",
         "authentication-context"},
    ],
    ("validation-agent", False): [
        {"independent-review", "evidence-quality", "reproducibility", "false-positives"},
    ],
    ("validation-agent", True): [
        {"independent-review", "evidence-quality", "reproducibility", "false-positives"},
        {"http-read-only"},
    ],
    ("exploitation-agent", True): [
        {"http-read-only"},
    ],
    ("active-testing-agent", True): [
        {"http-read-only", "broker", "request-validation", "evidence-capture",
         "active-recon", "same-origin-crawling", "endpoint-discovery"},
    ],
}


class PlanningContractError(ValueError):
    """Raised when the contract itself is inconsistent with the registry."""


def build_vocabulary(registry=None, *, available_agents=None) -> dict:
    """Derive the planner's real vocabulary from the Skill Registry.

    Only (agent, domain) pairs that actually select at least one Skill appear, and each pair
    lists exactly the tags that select one. A planner given this cannot invent an identifier
    without contradicting data it was handed.
    """
    registry = registry if registry is not None else load_registry()
    agents = sorted({agent for skill in registry["skills"]
                     for agent in skill["compatible_agents"]})
    if available_agents is not None:
        agents = [agent for agent in agents if agent in set(available_agents)]
    catalogue = {}
    for agent in agents:
        per_domain = {}
        for domain in sorted(DOMAINS):
            skills = select_skills(registry, domain=domain, agent=agent)
            if not skills:
                continue
            tags = sorted({tag for skill in skills for tag in skill["tags"]})
            per_domain[domain] = {
                "valid_skill_tags": tags,
                "skills": [
                    {"skill_id": skill["id"], "name": skill["name"],
                     "tags": sorted(skill["tags"]), "risk_class": skill["risk_class"]}
                    for skill in skills
                ],
            }
        if per_domain:
            catalogue[agent] = {"domains": sorted(per_domain), "by_domain": per_domain}
    mandatory = {}
    for (agent, active), groups in MANDATORY_TAGS.items():
        if agent not in catalogue:
            continue
        mandatory[f"{agent}|active_testing={str(active).lower()}"] = [sorted(group) for group in groups]
    return {
        "note": "This is the complete, authoritative vocabulary. Use only identifiers that "
                "appear here. A task whose domain/skill_tags pair selects no Skill is rejected "
                "deterministically before any specialist runs.",
        "agents": catalogue,
        "mandatory_tag_groups": mandatory,
        "all_domains": sorted(DOMAINS),
    }


def validate_requirement_tables(registry=None) -> None:
    """Fail loudly if :data:`MANDATORY_TAGS` names a tag or agent the registry does not have."""
    registry = registry if registry is not None else load_registry()
    known_tags = {tag.lower() for skill in registry["skills"] for tag in skill["tags"]}
    known_agents = {agent for skill in registry["skills"] for agent in skill["compatible_agents"]}
    for (agent, _active), groups in MANDATORY_TAGS.items():
        if agent not in known_agents:
            raise PlanningContractError(f"MANDATORY_TAGS names an unknown agent: {agent}")
        for group in groups:
            unknown = {tag for tag in group if tag.lower() not in known_tags}
            if unknown:
                raise PlanningContractError(
                    f"MANDATORY_TAGS[{agent}] names unregistered tag(s): {sorted(unknown)}")


def mandatory_groups(agent: str, active_testing: bool) -> list[set]:
    return MANDATORY_TAGS.get((agent, bool(active_testing)), [])


def _task_label(task, index):
    key = task.get("task_key") if isinstance(task, dict) else None
    return key if isinstance(key, str) and key.strip() else f"tasks[{index}]"


def plan_feedback(plan, *, registry=None, allowed_agents=None,
                  allowed_assets=None) -> list[dict]:
    """Validate ``plan`` and return structured problems; an empty list means it is acceptable.

    Each entry is ``{"where", "problem", "fix"}``. ``fix`` is actionable: it names the exact
    identifiers that *are* available, so a regeneration attempt has what it needs.
    """
    problems: list[dict] = []
    if not isinstance(plan, dict):
        return [{"where": "plan", "problem": "The plan must be a JSON object.",
                 "fix": "Return a single JSON object with a 'tasks' array."}]
    for error in PLAN_VALIDATOR.iter_errors(plan):
        where = "plan" + "".join(f"[{part!r}]" if isinstance(part, str) else f"[{part}]"
                                 for part in error.absolute_path)
        problems.append({"where": where, "problem": error.message,
                         "fix": "Match the plan schema exactly; do not add properties it does "
                                "not define and do not omit required ones."})
    tasks = plan.get("tasks")
    if not isinstance(tasks, list) or not tasks:
        problems.append({"where": "plan['tasks']",
                         "problem": "The plan has no tasks.",
                         "fix": "Return at least one task."})
        return problems

    registry = registry if registry is not None else load_registry()
    vocabulary = build_vocabulary(registry, available_agents=allowed_agents)
    seen_keys: set = set()
    keys = {task.get("task_key") for task in tasks if isinstance(task, dict)}

    for index, task in enumerate(tasks):
        label = _task_label(task, index)
        if not isinstance(task, dict):
            problems.append({"where": label, "problem": "Each task must be an object.",
                             "fix": "Return task objects, not strings or arrays."})
            continue
        key = task.get("task_key")
        if isinstance(key, str) and key in seen_keys:
            problems.append({"where": label, "problem": f"Duplicate task_key {key!r}.",
                             "fix": "Give every task a unique task_key."})
        if isinstance(key, str):
            seen_keys.add(key)

        agent, domain = task.get("agent"), task.get("domain")
        tags = task.get("skill_tags") if isinstance(task.get("skill_tags"), list) else []

        if allowed_agents is not None and agent not in set(allowed_agents):
            problems.append({
                "where": f"{label}.agent",
                "problem": f"{agent!r} is not an available specialist.",
                "fix": "Use one of: " + ", ".join(sorted(allowed_agents)) + "."})
        elif agent not in vocabulary["agents"]:
            problems.append({
                "where": f"{label}.agent",
                "problem": f"No registered Skill is compatible with agent {agent!r}.",
                "fix": "Use one of: " + ", ".join(sorted(vocabulary["agents"])) + "."})
        else:
            entry = vocabulary["agents"][agent]
            if domain not in entry["by_domain"]:
                problems.append({
                    "where": f"{label}.domain",
                    "problem": f"Agent {agent!r} has no Skill for domain {domain!r}.",
                    "fix": f"For {agent} use one of these domains: "
                           + ", ".join(entry["domains"]) + "."})
            else:
                valid = entry["by_domain"][domain]["valid_skill_tags"]
                lowered = {tag.lower() for tag in valid}
                unknown = [tag for tag in tags
                           if not isinstance(tag, str) or tag.lower() not in lowered]
                if unknown:
                    problems.append({
                        "where": f"{label}.skill_tags",
                        "problem": "These tags select no Skill for "
                                   f"agent={agent}, domain={domain}: {unknown}.",
                        "fix": "Choose from exactly these registry tags: "
                               + ", ".join(valid) + "."})
                elif not select_skills(registry, domain=domain, agent=agent, tags=tags):
                    problems.append({
                        "where": f"{label}.skill_tags",
                        "problem": "The tag combination selects no Skill.",
                        "fix": "Choose from exactly these registry tags: "
                               + ", ".join(valid) + "."})
                for group in mandatory_groups(agent, task.get("active_testing", False)):
                    if not {tag.lower() for tag in tags} & {tag.lower() for tag in group}:
                        problems.append({
                            "where": f"{label}.skill_tags",
                            "problem": f"A {agent} task with "
                                       f"active_testing={bool(task.get('active_testing'))} must "
                                       "carry its mandatory methodology.",
                            "fix": "Add at least one of: " + ", ".join(sorted(group)) + "."})

        for dependency in task.get("depends_on", []) or []:
            if dependency == key:
                problems.append({"where": f"{label}.depends_on",
                                 "problem": "A task cannot depend on itself.",
                                 "fix": "Remove the self-dependency."})
            elif dependency not in keys:
                problems.append({
                    "where": f"{label}.depends_on",
                    "problem": f"Unknown dependency {dependency!r}.",
                    "fix": "Depend only on task_key values present in this plan: "
                           + ", ".join(sorted(str(item) for item in keys if item)) + "."})

        if allowed_assets is not None:
            outside = [asset for asset in task.get("scope_subset", []) or []
                       if asset not in set(allowed_assets)]
            if outside:
                problems.append({
                    "where": f"{label}.scope_subset",
                    "problem": f"Out-of-scope assets: {outside}.",
                    "fix": "Use only exact members of exact_allowed_assets: "
                           + ", ".join(sorted(allowed_assets)) + "."})

    # Dependency cycles: report once for the plan rather than per task.
    remaining = {task["task_key"]: set(task.get("depends_on", []) or [])
                 for task in tasks
                 if isinstance(task, dict) and isinstance(task.get("task_key"), str)}
    settled: set = set()
    progressed = True
    while remaining and progressed:
        ready = [key for key, deps in remaining.items() if deps <= settled]
        progressed = bool(ready)
        for key in ready:
            settled.add(key)
            del remaining[key]
    if remaining:
        problems.append({
            "where": "plan['tasks']",
            "problem": "These tasks form a dependency cycle: " + ", ".join(sorted(remaining)) + ".",
            "fix": "Make depends_on a directed acyclic graph."})
    return problems


def render_feedback(problems) -> str:
    """Render structured problems as the correction message sent back to the planner."""
    lines = ["The previous plan was rejected by deterministic validation. "
             "Fix every item below and return a corrected plan.", ""]
    for item in problems:
        lines.append(f"- at {item['where']}: {item['problem']}")
        lines.append(f"  required: {item['fix']}")
    lines.append("")
    lines.append("Return ONLY the corrected JSON plan object. Do not explain the changes.")
    return "\n".join(lines)
