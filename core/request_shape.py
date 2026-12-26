"""Where a probe's value travels in an HTTP request, and how to place it there.

Until now every automated probe travelled in the query string of a GET request. The broker, the
evidence vault and the resolver's "was this really sent" check could already carry a request body
-- the schema has a ``body`` field, ``_send_once`` writes it to the wire, and ``_sent`` searches
``url + " " + body`` -- but the pipeline's plan methods only ever built a query string. That is the
single largest reach limit in the framework (``docs/CAPABILITY_AUDIT.md`` §5 #9): a POST form field
and a JSON document are where most modern API input arrives, and no automated class could put a
probe in either.

This module is the one place that turns *a parameter, a value and an input location* into a
concrete request shape -- method, URL, body and the ``Content-Type`` header that body needs. It is a
pure function with no I/O: the executor calls it to build a manifest, and a test can call it to
assert the shape without a broker. Keeping the placement here, rather than inline in each plan
method, is what lets query, form and JSON share one definition that the ``_sent`` check and the
oracle both already understand.

Deliberately NOT handled here, and tracked as the remainder of #9: headers, cookies, path segments
and multipart. A marker placed in a header or cookie would not appear in the vaulted ``url`` or
``body``, so the resolver could not confirm it was sent without a change to what the broker records
as evidence -- a separate, redaction-sensitive change. These keep their place in
``core.coverage.model.INPUT_LOCATIONS`` so they stay visible as gaps.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit, urlunsplit

#: Canonical input locations this module can place a probe in, named to match
#: ``core.coverage.model.INPUT_LOCATIONS`` so the two vocabularies cannot drift.
QUERY = "query"
FORM_BODY = "form_body"
JSON_BODY = "json_body"
INPUT_LOCATIONS = (QUERY, FORM_BODY, JSON_BODY)

#: Locations carried in a request body, which therefore require a body-capable method.
BODY_LOCATIONS = (FORM_BODY, JSON_BODY)

#: Methods that may carry a body. GET/HEAD never do -- the broker refuses a body on them
#: (``core.active_executor._validate_request``), and so does HTTP.
BODY_METHODS = ("POST", "PUT", "PATCH")

#: The ``Content-Type`` each body location is sent with.
CONTENT_TYPES = {FORM_BODY: "application/x-www-form-urlencoded",
                 JSON_BODY: "application/json"}

# The graph's discovery layer (``core.graph.ingest``) labels a form field ``location="form"`` and a
# query parameter ``location="query"``. Accept those spellings as aliases of the canonical names so
# a parameter discovered by the crawler is placed where discovery said it lives, without a second
# migration to rewrite existing graphs.
_ALIASES = {"form": FORM_BODY, "form-data": FORM_BODY, "body": FORM_BODY,
            "json": JSON_BODY, "application/json": JSON_BODY,
            "querystring": QUERY, "query_string": QUERY, "": QUERY}


class RequestShapeError(ValueError):
    """A probe cannot be placed as asked -- an unknown location, or a body on a GET endpoint."""


def normalize_location(location) -> str:
    """The canonical name for ``location``, or raise ``RequestShapeError``.

    ``None`` and the empty string mean the query string: a parameter with no recorded location is
    the common case (a query parameter), and treating it as such keeps every pre-existing
    hypothesis executable exactly as before.
    """
    text = str(location or "").strip().lower()
    text = _ALIASES.get(text, text)
    if text not in INPUT_LOCATIONS:
        raise RequestShapeError("unsupported input location: " + repr(location))
    return text


def is_body_location(location) -> bool:
    """True if ``location`` is carried in a request body (and so needs a POST/PUT/PATCH)."""
    return normalize_location(location) in BODY_LOCATIONS


@dataclass(frozen=True)
class PlacedRequest:
    """A concrete request shape: what the broker manifest's method, url, body and headers must be."""
    method: str
    url: str
    body: str | None = None
    headers: dict = field(default_factory=dict)
    location: str = QUERY


def place_probe(*, origin: str, path: str, endpoint_method: str, location, parameter: str,
                value: str) -> PlacedRequest:
    """Build the request that carries ``value`` for ``parameter`` at ``location``.

    * ``query`` -- the value is the query string and the request is a GET, whatever the endpoint's
      declared method. This matches the pipeline's long-standing behaviour exactly: a query probe
      is read-only, and replacing the whole query with the single probed parameter is what the
      executor already did.
    * ``form_body`` -- the value is sent as ``application/x-www-form-urlencoded`` in the body, with
      the endpoint's own body method (POST/PUT/PATCH). The query string is dropped.
    * ``json_body`` -- the value is sent as a one-key ``application/json`` document in the body,
      with the endpoint's own body method.

    Raises ``RequestShapeError`` for an unknown location, or for a body location on an endpoint
    whose method cannot carry a body -- the caller turns that into an INCONCLUSIVE evidence request
    rather than silently sending a GET where a POST was meant.
    """
    loc = normalize_location(location)
    base = urlsplit((origin or "").rstrip("/") + (path or "/"))
    scheme, netloc, concrete = base.scheme, base.netloc, base.path or "/"
    if loc == QUERY:
        # A query probe is always read-only, so it is a GET regardless of the endpoint's method.
        url = urlunsplit((scheme, netloc, concrete, urlencode({parameter: value}), ""))
        return PlacedRequest("GET", url, None, {}, QUERY)
    method = str(endpoint_method or "").upper()
    if method not in BODY_METHODS:
        raise RequestShapeError(
            f"a {loc} probe needs a body-carrying method (one of {', '.join(BODY_METHODS)}), "
            f"but the endpoint's method is {method or 'unset'}")
    url = urlunsplit((scheme, netloc, concrete, "", ""))
    body = urlencode({parameter: value}) if loc == FORM_BODY else json.dumps({parameter: value})
    return PlacedRequest(method, url, body, {"Content-Type": CONTENT_TYPES[loc]}, loc)


def find_active_probe_approval(approved_active_probes, *, method: str, path: str,
                               origin: str = "") -> dict | None:
    """The operator's approval for a body-method probe of ``(method, path[, origin])``, or ``None``.

    ``approved_active_probes`` is the ``rules_of_engagement`` list of endpoints the operator has
    individually approved for automated benign active probing. A body probe is a POST/PUT/PATCH,
    which the broker treats as state-changing and refuses without a timestamped approval (CLAUDE.md
    rule 6); this is where that approval comes from, and it is never invented here.

    Shared by the planner policy gate (which decides whether a state-changing hypothesis may run at
    all) and the executor (which attaches the approval to the broker manifest), so the two cannot
    drift on what counts as approved. An entry matches on method and path, and on origin when it
    names one. Returns a broker-shaped ``operator_approval`` dict only when the entry is complete.
    """
    want_origin = str(origin or "").rstrip("/")
    for entry in approved_active_probes or []:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("method", "")).upper() != str(method).upper():
            continue
        if str(entry.get("path", "")) != str(path):
            continue
        if entry.get("origin") and str(entry["origin"]).rstrip("/") != want_origin:
            continue
        approval = {"approved": True, "approved_by": entry.get("approved_by"),
                    "approved_at": entry.get("approved_at"), "reason": entry.get("reason")}
        if all(approval.get(key) for key in ("approved_by", "approved_at", "reason")):
            return approval
    return None
