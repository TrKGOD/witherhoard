"""Coverage questions, gap ranking and the proposals the existing planner is fed.

This module only reads the ledger and the graph. It answers the questions the four earlier
coverage views could not -- which parameters of this endpoint were examined for SQL injection,
as which identity, and which of those attempts actually reached the target -- and turns the
meaningful gaps into proposals for :meth:`core.planner.loop.AdaptivePlanner.add_proposals`.

There is no second planner here. A proposal is a *candidate*: it goes through the same
``candidate_from_proposal`` constructor, the same deterministic ``PolicyValidator`` and the same
scoring as a generated one, so coverage can never widen scope, pick an identity or authorize a
test. All it can do is say which cell is still empty.

Why the proposals are narrow on purpose
---------------------------------------
``generate_candidates`` already proposes every class its evidence supports, capped at
``MAX_PROBED_PARAMETERS`` parameters per class per endpoint. The gap that cap leaves -- a wide
endpoint whose fifth parameter was never examined -- is the gap worth re-proposing, one at a
time, ranked. So proposals are emitted only for a cell that has no hypothesis at all, and only
for classes whose applicability can be decided from the executor's own public rule
(``core.probes.parameter_hint``), so a proposed test is one that can actually be carried out:

* ``sqli`` and ``xss`` have no name signal, so any probeable parameter is a candidate;
* ``open_redirect``, ``path_traversal`` and ``ssti`` are proposed only for a parameter whose
  name matches that class's hint list;
* ``ssrf`` is never auto-proposed: its strategy needs an operator-run, scope-listed callback
  that this framework never hosts, so a proposal without one could only reach INCONCLUSIVE;
* ``idor_bola`` and ``bfla`` are endpoint- and object-grain and are already generated from
  control-plane ownership and role facts, which coverage must not restate.

Everything excluded here stays visible as a gap -- that is the point of the gap register. It is
simply not turned into an automated proposal.
"""
from __future__ import annotations

from core.coverage.model import (ATTACK_SURFACE, AUTOMATED_CLASSES, BLOCKED, BUSINESS_LOGIC,
                                 CONCLUSIVE_STATES, IDENTITY, INCONCLUSIVE, MANUAL_CLASSES,
                                 NEEDS_OPERATOR, NOT_TESTED, PLANNED, RUNNING,
                                 VULNERABILITY_CLASS, CATEGORY_CLASSES, is_automated)
from core.probes import parameter_hint, probeable_parameter

#: Categories coverage may propose, and whether the class has a name signal. Ordered by the
#: priority a gap in them deserves.
PROPOSABLE_CATEGORIES = ("sqli", "xss", "path_traversal", "open_redirect", "ssti")
_NO_NAME_SIGNAL = frozenset({"sqli", "xss"})

#: Why a cell is a gap. Reported verbatim so an operator can act on it.
GAP_REASONS = {
    NOT_TESTED: "never tested",
    PLANNED: "planned, not yet executed",
    RUNNING: "execution in progress",
    INCONCLUSIVE: "tested without a conclusion",
    BLOCKED: "refused by policy",
    NEEDS_OPERATOR: "waiting on the operator",
}

_CLASS_WEIGHT = {"sqli": 0.95, "object_authorization": 0.9, "function_authorization": 0.9,
                 "ssrf": 0.85, "path_traversal": 0.8, "ssti": 0.8, "open_redirect": 0.6,
                 "reflected_input": 0.6}


class CoverageIntelligence:
    def __init__(self, ledger, *, graph=None):
        self.ledger = ledger
        self.graph = graph if graph is not None else getattr(ledger, "graph", None)

    # -- helpers -------------------------------------------------------------------------
    @staticmethod
    def _endpoint_of(cell) -> str:
        return cell["parent_subject_key"] or cell["subject_key"]

    def _class_cells(self) -> list[dict]:
        return self.ledger.items(dimension=VULNERABILITY_CLASS)

    def _surface(self, subject_type: str) -> list[dict]:
        return self.ledger.items(dimension=ATTACK_SURFACE, subject_type=subject_type)

    def _endpoint_node(self, endpoint_key: str):
        if self.graph is None or not endpoint_key:
            return None
        return (self.graph.get_node("endpoint", endpoint_key)
                or self.graph.get_node("route", endpoint_key))

    # -- the coverage questions -----------------------------------------------------------
    def endpoints_discovered_but_untested(self) -> list[dict]:
        """Endpoints with no executed test of any class. Discovery is not testing."""
        tested = {self._endpoint_of(cell) for cell in self._class_cells() if cell["executed"]}
        return [{"endpoint": cell["subject_key"], "label": cell["subject_label"],
                 "method": cell["attributes"].get("method"),
                 "state": cell["state"], "importance": cell["importance"]}
                for cell in self._surface("endpoint") if cell["subject_key"] not in tested]

    def endpoints_tested_for(self, vulnerability_class: str) -> dict:
        """Which endpoints were examined for one class, and which were not."""
        cells = self.ledger.items(dimension=VULNERABILITY_CLASS,
                                  vulnerability_class=vulnerability_class)
        executed = {self._endpoint_of(cell) for cell in cells if cell["executed"]}
        concluded = {self._endpoint_of(cell) for cell in cells
                     if cell["executed"] and cell["state"] in CONCLUSIVE_STATES}
        known = {cell["subject_key"] for cell in self._surface("endpoint")}
        return {"vulnerability_class": vulnerability_class,
                "executed": sorted(executed), "concluded": sorted(concluded),
                "considered_not_executed": sorted({self._endpoint_of(c) for c in cells} - executed),
                "never_considered": sorted(known - {self._endpoint_of(c) for c in cells}),
                "automated_executor": is_automated(vulnerability_class)}

    def classes_for_endpoint(self, endpoint_key: str) -> dict:
        """Per class at one endpoint: considered, executed, concluded, and as which identities."""
        cells = [cell for cell in self._class_cells() if self._endpoint_of(cell) == endpoint_key]
        by_class: dict = {}
        for cell in cells:
            bucket = by_class.setdefault(cell["vulnerability_class"], {
                "cells": 0, "executed": 0, "concluded": 0, "states": {}, "identities": set(),
                "parameters": set()})
            bucket["cells"] += 1
            bucket["executed"] += 1 if cell["executed"] else 0
            bucket["concluded"] += 1 if (cell["executed"]
                                         and cell["state"] in CONCLUSIVE_STATES) else 0
            bucket["states"][cell["state"]] = bucket["states"].get(cell["state"], 0) + 1
            if cell["identity"]:
                bucket["identities"].add(cell["identity"])
            if cell["subject_type"] == "parameter":
                bucket["parameters"].add(cell["subject_label"] or cell["subject_key"])
        for bucket in by_class.values():
            bucket["identities"] = sorted(bucket["identities"])
            bucket["parameters"] = sorted(bucket["parameters"])
        considered = set(by_class)
        return {"endpoint": endpoint_key, "by_class": by_class,
                "classes_considered": sorted(considered),
                "classes_never_considered": sorted(set(AUTOMATED_CLASSES) - considered),
                "classes_without_automation": sorted(MANUAL_CLASSES)}

    def parameters_untested(self, *, vulnerability_class: str | None = None) -> list[dict]:
        """Discovered parameters with no executed test (optionally of one class)."""
        cells = self.ledger.items(dimension=VULNERABILITY_CLASS, subject_type="parameter",
                                  **({"vulnerability_class": vulnerability_class}
                                     if vulnerability_class else {}))
        executed = {cell["subject_key"] for cell in cells if cell["executed"]}
        untested = []
        for cell in self._surface("parameter"):
            if cell["subject_key"] in executed:
                continue
            untested.append({"parameter": cell["subject_label"] or cell["subject_key"],
                             "subject_key": cell["subject_key"],
                             "endpoint": cell["parent_subject_key"],
                             "input_location": cell["attributes"].get("input_location"),
                             "probeable": bool(cell["attributes"].get("probeable")),
                             "vulnerability_class": vulnerability_class})
        return untested

    def identity_coverage(self) -> dict:
        """Which identities tests were actually run as, and which known identities never were."""
        known = {cell["subject_key"] for cell in self.ledger.items(dimension=IDENTITY,
                                                                   subject_type="identity")}
        used, executed_as = set(), set()
        for cell in self._class_cells():
            if cell["identity"]:
                used.add(cell["identity"])
                if cell["executed"]:
                    executed_as.add(cell["identity"])
        return {"known_identities": sorted(known), "tests_proposed_as": sorted(used),
                "tests_executed_as": sorted(executed_as),
                "identities_never_tested_as": sorted(known - executed_as),
                "anonymous_cells": len([c for c in self._class_cells() if not c["identity"]]),
                "note": "Identities come from the control plane. A test running as an identity "
                        "never grants it anything."}

    def authorization_coverage(self) -> dict:
        """Object-ownership and function-access cells, which are what BOLA/BFLA testing is about."""
        def _fold(subject_type):
            out = []
            for cell in self.ledger.items(dimension=IDENTITY, subject_type=subject_type):
                out.append({"subject": cell["subject_key"], "identity": cell["identity"],
                            "state": cell["state"], "executed": cell["executed"],
                            "is_gap": cell["is_gap"]})
            return out
        return {"object_ownership": _fold("object_ownership"),
                "function_access": _fold("function_access")}

    def business_logic_coverage(self) -> list[dict]:
        return [{"subject_type": cell["subject_type"], "subject": cell["subject_key"],
                 "label": cell["subject_label"], "state": cell["state"],
                 "executed": cell["executed"], "is_gap": cell["is_gap"]}
                for cell in self.ledger.items(dimension=BUSINESS_LOGIC)]

    def untested_attack_surface(self) -> dict:
        """Everything discovered that nothing has been executed against, by subject type.

        Reads ``executed`` alone: a surface cell an executed test touched was rolled up to
        ``TESTED`` when that test was recorded (:meth:`CoverageLedger.rollup_facets`), so there is
        one answer to "did anything run here?" rather than two derivations that can disagree.
        """
        out: dict = {}
        for cell in self.ledger.items(dimension=ATTACK_SURFACE, executed=False):
            out.setdefault(cell["subject_type"], []).append(cell["subject_key"])
        return {subject: sorted(keys) for subject, keys in sorted(out.items())}

    def inconclusive(self) -> list[dict]:
        return self._gap_view([INCONCLUSIVE])

    def blocked(self) -> list[dict]:
        return self._gap_view([BLOCKED])

    def needs_operator(self) -> list[dict]:
        return self._gap_view([NEEDS_OPERATOR])

    def _gap_view(self, states) -> list[dict]:
        return [{"item_id": cell["item_id"], "dimension": cell["dimension"],
                 "subject": cell["subject_key"], "label": cell["subject_label"],
                 "vulnerability_class": cell["vulnerability_class"],
                 "identity": cell["identity"], "state": cell["state"],
                 "reason": cell["state_reason"], "attempts": cell["attempts"],
                 "hypothesis_id": cell["hypothesis_id"]}
                for cell in self.ledger.items(states=states)]

    # -- gap ranking ---------------------------------------------------------------------
    def _gap_score(self, cell) -> float:
        score = float(cell["importance"])
        vclass = cell["vulnerability_class"]
        if vclass:
            score += 0.4 * _CLASS_WEIGHT.get(vclass, 0.5)
            if not is_automated(vclass):
                score -= 0.4          # a real gap, but not one this framework can close itself
        if cell["state"] == NOT_TESTED:
            score += 0.2
        elif cell["state"] == INCONCLUSIVE:
            score += 0.05
        elif cell["state"] in (BLOCKED, NEEDS_OPERATOR):
            score -= 0.2              # the operator has to move first
        if cell["attempts"]:
            score -= 0.05 * min(cell["attempts"], 4)
        if cell["attributes"].get("state_changing"):
            score -= 0.1             # needs explicit approval before it can run at all
        return round(score, 4)

    def gaps(self, *, limit: int = 50, dimension: str | None = None,
             automated_only: bool = False) -> list[dict]:
        """Every cell that is not a concluded, executed test, most meaningful first."""
        out = []
        for cell in self.ledger.items(dimension=dimension):
            if not cell["is_gap"]:
                continue
            vclass = cell["vulnerability_class"]
            if automated_only and vclass and not is_automated(vclass):
                continue
            out.append({
                "item_id": cell["item_id"], "dimension": cell["dimension"],
                "subject_type": cell["subject_type"], "subject": cell["subject_key"],
                "label": cell["subject_label"], "endpoint": cell["parent_subject_key"],
                "vulnerability_class": vclass, "identity": cell["identity"],
                "state": cell["state"],
                "why": (GAP_REASONS.get(cell["state"], cell["state"])
                        + ("" if not vclass or is_automated(vclass)
                           else "; no automated executor or oracle for this class")),
                "reason_recorded": cell["state_reason"], "attempts": cell["attempts"],
                "hypothesis_id": cell["hypothesis_id"], "rank": self._gap_score(cell)})
        out.sort(key=lambda item: (-item["rank"], item["dimension"], item["subject"],
                                   item["vulnerability_class"] or "", item["identity"] or ""))
        return out[:max(0, int(limit))]

    # -- planner proposals ----------------------------------------------------------------
    def _considered(self) -> set:
        """(subject_key, vulnerability_class) pairs a hypothesis already exists for.

        Identity is deliberately not part of the key: a parameter already examined for a class
        as *some* identity has been considered, and re-proposing it under another identity is
        the brute-force expansion the planner exists to avoid.
        """
        return {(cell["subject_key"], cell["vulnerability_class"])
                for cell in self._class_cells()}

    def _proposal(self, cell, category, vclass, endpoint_node, identity, hint) -> dict:
        label = cell["subject_label"] or cell["subject_key"]
        endpoint_key = endpoint_node["key"]
        attrs = endpoint_node.get("attributes", {}) or {}
        state_changing = (str(attrs.get("method", "GET")).upper() in ("POST", "PUT", "PATCH",
                                                                      "DELETE")
                          or bool(attrs.get("state_changing")))
        return {
            "category": category,
            "target_node_id": endpoint_node["node_id"],
            "target_label": endpoint_node.get("label") or endpoint_key,
            "required_identity": identity,
            "parameter": label,
            "proposed_test": (f"Examine parameter '{label}' of {endpoint_key} for "
                              f"{vclass}: the coverage ledger has no executed test of this "
                              "class against this parameter."),
            "expected_outcomes": "A conclusion for this parameter, or a recorded reason there is none.",
            "supporting_evidence": [f"coverage gap: {label} of {endpoint_key} never examined "
                                    f"for {vclass}"]
                                   + ([f"parameter name matches the {category} hint '{hint}'"]
                                      if hint else []),
            "state_changing": state_changing,
            "confidence": 0.2,
            "coverage_item_id": cell["item_id"],
        }

    def proposals(self, *, limit: int = 10) -> list[dict]:
        """Planner-shaped proposals for the highest-ranked parameter gaps.

        Shaped for ``AdaptivePlanner.add_proposals``; each still passes policy and scoring.
        """
        if self.graph is None:
            return []
        considered = self._considered()
        candidates = []
        for cell in self._surface("parameter"):
            label = str(cell["subject_label"] or cell["subject_key"])
            if not cell["attributes"].get("probeable", probeable_parameter(label)):
                continue
            endpoint_node = self._endpoint_node(cell["parent_subject_key"])
            if endpoint_node is None:
                continue
            identity = self._accessing_identity(endpoint_node["node_id"])
            for category in PROPOSABLE_CATEGORIES:
                vclass = CATEGORY_CLASSES.get(category)
                if vclass is None or (cell["subject_key"], vclass) in considered:
                    continue
                hint = None
                if category not in _NO_NAME_SIGNAL:
                    hint = parameter_hint(label, category)
                    if hint is None:
                        continue
                proposal = self._proposal(cell, category, vclass, endpoint_node, identity, hint)
                rank = round(cell["importance"] + 0.4 * _CLASS_WEIGHT.get(vclass, 0.5), 4)
                candidates.append((-rank, cell["subject_key"], category, proposal))
        candidates.sort(key=lambda item: item[:3])
        return [proposal for _rank, _key, _category, proposal in candidates[:max(0, int(limit))]]

    def _accessing_identity(self, endpoint_node_id):
        """The identity the planner itself would run this endpoint's tests as."""
        from core.planner.candidates import accessing_identity
        return accessing_identity(self.graph, endpoint_node_id)

    # -- reporting -----------------------------------------------------------------------
    def by_endpoint(self) -> list[dict]:
        out = []
        parameters: dict = {}
        for cell in self._surface("parameter"):
            parameters.setdefault(cell["parent_subject_key"], []).append(cell)
        executed_params = {cell["subject_key"] for cell in self._class_cells()
                           if cell["executed"] and cell["subject_type"] == "parameter"}
        for cell in self._surface("endpoint"):
            key = cell["subject_key"]
            classes = self.classes_for_endpoint(key)
            params = parameters.get(key, [])
            out.append({
                "endpoint": key, "label": cell["subject_label"],
                "method": cell["attributes"].get("method"),
                "state_changing": bool(cell["attributes"].get("state_changing")),
                "importance": cell["importance"],
                "parameters_discovered": len(params),
                "parameters_executed": len([p for p in params
                                            if p["subject_key"] in executed_params]),
                "parameters_untested": sorted(str(p["subject_label"] or p["subject_key"])
                                              for p in params
                                              if p["subject_key"] not in executed_params),
                "classes_considered": classes["classes_considered"],
                "classes_never_considered": classes["classes_never_considered"],
                "by_class": {vclass: {"executed": bucket["executed"],
                                      "concluded": bucket["concluded"],
                                      "states": bucket["states"],
                                      "identities": bucket["identities"],
                                      "parameters": bucket["parameters"]}
                             for vclass, bucket in classes["by_class"].items()},
                "executed_any": any(bucket["executed"] for bucket in classes["by_class"].values()),
            })
        return out

    def by_vulnerability_class(self) -> dict:
        out: dict = {}
        for vclass in VULNERABILITY_CLASSES_FOR_REPORT:
            cells = self.ledger.items(dimension=VULNERABILITY_CLASS, vulnerability_class=vclass)
            executed = [cell for cell in cells if cell["executed"]]
            out[vclass] = {
                "automated_executor": is_automated(vclass),
                "cells": len(cells), "executed": len(executed),
                "supported": len([c for c in executed if c["state"] == "SUPPORTED"]),
                "refuted": len([c for c in executed if c["state"] == "REFUTED"]),
                "inconclusive": len([c for c in cells if c["state"] == INCONCLUSIVE]),
                "blocked": len([c for c in cells if c["state"] == BLOCKED]),
                "needs_operator": len([c for c in cells if c["state"] == NEEDS_OPERATOR]),
                "not_tested": len([c for c in cells if c["state"] == NOT_TESTED]),
                "endpoints_executed": sorted({self._endpoint_of(c) for c in executed}),
            }
        return out

    def report(self) -> dict:
        """The coverage block the Reporting Engine embeds. Gaps are first-class, not a footnote."""
        counts = self.ledger.counts()
        return {
            "summary": counts,
            "by_vulnerability_class": self.by_vulnerability_class(),
            "by_endpoint": self.by_endpoint(),
            "identity_coverage": self.identity_coverage(),
            "authorization_coverage": self.authorization_coverage(),
            "business_logic_coverage": self.business_logic_coverage(),
            "untested_attack_surface": self.untested_attack_surface(),
            "endpoints_discovered_but_untested": self.endpoints_discovered_but_untested(),
            "inconclusive": self.inconclusive(),
            "blocked": self.blocked(),
            "needs_operator": self.needs_operator(),
            "top_gaps": self.gaps(limit=25),
            "classes_without_automation": sorted(MANUAL_CLASSES),
            "note": "Coverage counts executed tests only. A discovered endpoint, a proposed test "
                    "and a blocked test are gaps, not coverage; an inconclusive test consumed "
                    "effort and answered nothing, so it stays a gap too. Classes listed under "
                    "classes_without_automation have no executor or oracle in this framework and "
                    "require operator-led testing.",
        }


#: Report over every class the model knows, so a class with no cell at all is still visible.
VULNERABILITY_CLASSES_FOR_REPORT = tuple(AUTOMATED_CLASSES) + tuple(MANUAL_CLASSES)
