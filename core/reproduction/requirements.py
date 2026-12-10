"""What a class needs to be reproducible, and which single format suits it.

Both answers are derived from the registry that already exists. ``core.pipeline.strategies``
records, per vulnerability class, the *shape* of the test that establishes it -- one request,
a paired comparison, a boolean triple, or an out-of-band callback -- and
``core.evidence_contracts.CLASS_REQUIREMENTS`` records which artifact types a claim of that
class needs. A reproduction's form follows from the shape, and its sufficiency from the
contract, so neither is redeclared here:

* ``single`` -- one request, one response judged on its own. A raw HTTP request plus a curl
  command is the whole reproduction; a script would add nothing.
* ``pair`` -- the same request as two identities, compared. The comparison is the proof, so
  the package needs a program that performs both calls and diffs them: Python.
* ``triple`` -- a baseline and a boolean pair, compared. Same reasoning: Python.
* ``single_response`` -- the signal arrives out of band, at a listener the operator runs. The
  package orchestrates around that listener, which is shell work: Bash.

JavaScript and PowerShell are in the schema's vocabulary and are not selected by any class
here. Offering them would mean claiming a renderer that does not exist; the format table says
plainly which formats the generator can actually produce.
"""
from __future__ import annotations

from core.evidence_contracts import CLASS_REQUIREMENTS
from core.pipeline.strategies import STRATEGIES

PYTHON = "python"
BASH = "bash"
CURL = "curl"
HTTP_RAW = "http_raw"
NONE = "none"

#: Formats this generator can render. The migration's CHECK is wider on purpose (it is the
#: vocabulary); this is what is implemented.
IMPLEMENTED_FORMATS = (PYTHON, BASH, CURL, HTTP_RAW, NONE)

#: Reproduction shape -> the primary format and the companion files that go with it.
_SHAPE_FORMATS = {
    "single": (CURL, (HTTP_RAW,)),
    "pair": (PYTHON, (HTTP_RAW,)),
    "triple": (PYTHON, (HTTP_RAW,)),
    "single_response": (BASH, (HTTP_RAW,)),
}

#: vulnerability_class -> the strategy that establishes it. Built from STRATEGIES so a class
#: can never be reproducible here while being unknown to the pipeline.
BY_CLASS = {strategy.vulnerability_class: strategy for strategy in STRATEGIES.values()}

#: Classes whose reproduction needs more than one authorized identity. The package must then
#: name both roles and refuse to guess either.
_MULTI_IDENTITY = frozenset({"object_authorization", "function_authorization"})

#: Classes whose reproduction depends on infrastructure the operator runs, not on this
#: framework. Named so the README states the precondition instead of implying automation.
_OPERATOR_INFRASTRUCTURE = {
    "ssrf": "An out-of-band callback listener the operator runs, already configured as "
            "rules_of_engagement.ssrf_callback_url and listed in scope. This framework never "
            "starts or hosts a listener.",
}


class ReproductionRequirementError(ValueError):
    pass


def requirements_for(vulnerability_class: str) -> dict:
    """The reproduction requirements for a class, or a documented refusal for an unknown one."""
    strategy = BY_CLASS.get(vulnerability_class)
    contract = sorted(CLASS_REQUIREMENTS.get(_contract_key(vulnerability_class), set()))
    if strategy is None:
        return {
            "vulnerability_class": vulnerability_class,
            "reproducible": False,
            "reason": ("no pipeline strategy establishes this class, so there is no known "
                       "reproduction shape for it"),
            "output_format": NONE, "companion_formats": (),
            "required_artifact_types": contract,
            "required_identities": 1, "operator_infrastructure": None,
            "shape": None, "title": vulnerability_class,
        }
    primary, companions = _SHAPE_FORMATS.get(strategy.shape, (NONE, ()))
    return {
        "vulnerability_class": vulnerability_class,
        "reproducible": primary != NONE,
        "reason": None if primary != NONE else "unsupported reproduction shape: " + strategy.shape,
        "output_format": primary,
        "companion_formats": companions,
        "required_artifact_types": contract or ["http_request", "http_response"],
        "required_identities": 2 if vulnerability_class in _MULTI_IDENTITY else 1,
        "operator_infrastructure": _OPERATOR_INFRASTRUCTURE.get(vulnerability_class),
        "shape": strategy.shape,
        "title": strategy.title,
        "technique_note": strategy.note,
        "category": strategy.category,
    }


def _contract_key(vulnerability_class: str) -> str:
    """Map an oracle's class name onto the evidence contract's vocabulary.

    ``CLASS_REQUIREMENTS`` is keyed by the short names an agent writes in a handoff (``idor``,
    ``authorization``); the oracles use their own (``object_authorization``). The mapping lives
    here, once, rather than either vocabulary being changed to suit the other.
    """
    aliases = {
        "object_authorization": "idor",
        "function_authorization": "authorization",
        "reflected_input": "xss",
        "open_redirect": "dast",
        "ssti": "dast",
        "path_traversal": "dast",
        "security_header": "dast",
    }
    return aliases.get(vulnerability_class, vulnerability_class)


def sufficiency(vulnerability_class: str, available_artifact_types) -> dict:
    """Is the available evidence enough to reproduce this class, and if not, what is missing?

    ``available_artifact_types`` must already be filtered to artifacts in a *substantiating*
    collection state. A proposed request or a generated script is not evidence, and passing
    one here would make an insufficient package look sufficient.
    """
    needs = requirements_for(vulnerability_class)
    available = set(available_artifact_types)
    missing = sorted(set(needs["required_artifact_types"]) - available)
    # reproduction_notes are written *by* the generator, so their absence beforehand is not a
    # reason to refuse: the package supplies them. Every other required type must already exist.
    blocking = [item for item in missing if item != "reproduction_notes"]
    return {
        "vulnerability_class": vulnerability_class,
        "sufficient": needs["reproducible"] and not blocking,
        "reproducible_class": needs["reproducible"],
        "missing_artifact_types": missing,
        "blocking_artifact_types": blocking,
        "available_artifact_types": sorted(available),
        "note": ("Sufficiency is about whether a reproduction can be written from the recorded "
                 "evidence. It is not a statement that the vulnerability exists."),
    }
