"""Reproduction and PoC package generation, from recorded evidence only.

A package is built from artifacts the engagement already holds, verified through the Evidence
Vault, and its files are stored as ``generated`` artifacts in that same vault. The generator
has no network transport at all: there is no path from here to a socket, so a generated
reproduction can only ever be *sent* through the scope-enforcing broker, with its scope
checks, rate limits and per-request operator approval for anything state-changing.

``reproduction_state`` is the distinction this package exists to keep:

``generated``
    The files exist. Nothing has been run. This is not proof of anything.
``executed``
    The package's requests were executed through the broker, and the record names those
    ledger executions.
``independently_validated``
    A validation record whose own ``evidence_verified`` flag is set, produced by a validator
    other than the finding's proposer, judged the evidence of such an execution.

See ``docs/REPRODUCTION_PACKAGES.md``.
"""
from core.reproduction.generator import (EXECUTED, GENERATED, INDEPENDENTLY_VALIDATED, STATES,
                                         ReproductionError, ReproductionGenerator,
                                         export_package, package_integrity_hash)
from core.reproduction.requirements import requirements_for, sufficiency

__all__ = ["ReproductionGenerator", "ReproductionError", "export_package",
           "package_integrity_hash", "requirements_for", "sufficiency",
           "GENERATED", "EXECUTED", "INDEPENDENTLY_VALIDATED", "STATES"]
