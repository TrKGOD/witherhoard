"""Synthetic, broker-shaped HTTP evidence for benchmarks and tests.

The validation engine resolves evidence from the vault and refuses data embedded in a request,
so fixtures must put real artifacts in a real vault. These helpers write artifacts in exactly
the JSON shape the HTTP broker stores (``{"url","status","headers","body",...}``), tagged
``synthetic``. They never contain real engagement data.
"""
from __future__ import annotations

import json

from core.execution_ledger import ExecutionLedger

_BODIES = {
    "same": (200, '{"id":7,"owner":"bob"}'),        # a non-owner receives the owner's representation
    "denied": (403, '{"error":"forbidden"}'),        # a non-owner is refused
    "granted": (200, '{"id":9,"owner":"carol"}'),    # a non-owner gets a different, successful response
}


def capture_http_response(vault, engagement_id: str, name: str, *, status: int = 200, body: str = "",
                          headers: dict | None = None, url: str = "https://app.local/api/orders/7",
                          execution_id: str | None = None, captured_by: str = "synthetic-fixture") -> str:
    artifact = {"url": url, "status": status, "headers": headers or {}, "cookie_security_flags": [],
                "body": body, "body_truncated": False, "note": "synthetic benchmark/test fixture"}
    stored = vault.capture(engagement_id, "http_response", name + "-response.json",
                           json.dumps(artifact, sort_keys=True).encode(), captured_by, redacted=True,
                           execution_id=execution_id)
    return stored["evidence_id"]


def capture_dom_execution(vault, engagement_id: str, name: str, *, marker: str, executed: bool = True,
                          detail: str = "the injected script ran", request_url: str | None = None,
                          captured_by: str = "synthetic-fixture") -> str:
    """A browser's record that an injected script executed -- the only evidence that can carry a
    reflected-input hypothesis to SUPPORTED.

    ``core.browser.execution`` is what produces these for real; this fixture builds the same shape
    so the resolver and oracle path can be tested without a browser.
    """
    artifact = {"marker": marker, "executed": executed, "detail": detail, "observed_by": captured_by,
                "request_url": request_url, "outcome": "executed" if executed else "not_executed",
                "note": "synthetic benchmark/test fixture"}
    stored = vault.capture(engagement_id, "dom_execution", name + "-execution.json",
                           json.dumps(artifact, sort_keys=True).encode(), captured_by, redacted=True)
    return stored["evidence_id"]


def capture_http_request(vault, engagement_id: str, name: str, *, url: str, method: str = "GET",
                         body: str | None = None, execution_id: str | None = None,
                         identity: str | None = None, credential_fingerprint: str | None = None,
                         captured_by: str = "synthetic-fixture") -> str:
    """The same artifact shape ``core/active_executor.py`` vaults for a brokered request.

    ``identity`` and ``credential_fingerprint`` are what let the validation layer refuse to
    attribute a response to an identity that did not fetch it, so a fixture that omits them is
    refused by the authorization builders exactly as a real artifact captured without them is.
    """
    artifact = {"request_id": name, "method": method, "url": url, "headers": {}, "body": body,
                "identity": identity, "credential_fingerprint": credential_fingerprint}
    stored = vault.capture(engagement_id, "http_request", name + "-request.json",
                           json.dumps(artifact, sort_keys=True).encode(), captured_by, redacted=True,
                           execution_id=execution_id)
    return stored["evidence_id"]


def capture_callback_log(vault, engagement_id: str, name: str, *, events: list,
                         captured_by: str = "synthetic-fixture") -> str:
    """An operator-maintained out-of-band callback log -- the only evidence that can carry an
    ssrf hypothesis to SUPPORTED. Non-HTTP, so it is captured as evidence type ``other``.
    """
    artifact = {"events": events, "note": "synthetic benchmark/test fixture"}
    stored = vault.capture(engagement_id, "other", name + "-callback.json",
                           json.dumps(artifact, sort_keys=True).encode(), captured_by, redacted=True)
    return stored["evidence_id"]


def authorization_pair(vault, engagement_id: str, tag: str, *, first_label: str, second_label: str,
                       first: tuple, second: tuple, url: str = "https://app.local/api/orders/7",
                       first_credentials: str = "fp-first",
                       second_credentials: str = "fp-second") -> dict:
    """Two brokered sides of an authorization comparison, as four vaulted artifacts.

    Each side's request and response share one ``execution_id``, because that is what ties the
    identity recorded in the request to the response it produced -- the resolver refuses a pair
    whose two halves came from different executions. The two sides carry different credential
    fingerprints, because two responses fetched with the same credentials are not two identities
    however they are labelled.
    """
    ledger = ExecutionLedger(vault.store.connection)
    sides = {}
    for role, label, (status, body), credentials in (
            ("first", first_label, first, first_credentials),
            ("second", second_label, second, second_credentials)):
        # A real ledger row, because the evidence table requires the execution to exist and to
        # belong to this engagement -- which is precisely the link the resolver relies on.
        execution = ledger.create(engagement_id=engagement_id, kind="http", tool_id="synthetic-fixture",
                                  execution_profile="SAFE", request={"url": url, "identity": label},
                                  actor="synthetic-fixture")
        sides[role] = {
            "request": capture_http_request(vault, engagement_id, f"{tag}-{role}", url=url,
                                            execution_id=execution, identity=label,
                                            credential_fingerprint=credentials),
            "response": capture_http_response(vault, engagement_id, f"{tag}-{role}", status=status,
                                              body=body, url=url, execution_id=execution),
        }
    return sides


def bola_request(vault, engagement_id: str, tag: str, *, other: str = "same") -> dict:
    """An object-authorization validation request whose evidence lives in ``vault``."""
    sides = authorization_pair(vault, engagement_id, tag, first_label="bob", second_label="alice",
                               first=_BODIES["same"], second=_BODIES[other])
    return {
        "vulnerability_class": "object_authorization",
        "evidence": {
            "owner_request": sides["first"]["request"],
            "owner_response": sides["first"]["response"],
            "other_request": sides["second"]["request"],
            "other_response": sides["second"]["response"],
        },
        "owner_identity": "bob", "other_identity": "alice", "object_reference": "order-7",
    }
