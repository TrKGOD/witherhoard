"""Benign probe payloads whose effect is *decidable* from one response.

A probe here is not a generic attack payload. Each one is built so that a single verified response
answers the question "did the application do the thing this class is about?" without guessing, and
so that the answer cannot be produced by an application merely echoing input. That property is
what keeps precision high, and it is chosen per class:

* **open redirect** — the payload is a URL on a reserved, non-resolvable ``.invalid`` host. The
  question is whether the application's ``Location`` *hostname* becomes that host. A reflection of
  the payload anywhere else in the header, including in a query string, answers "no".
* **SSTI** — the payload asks the server to multiply two primes the caller chose. Arithmetic the
  attacker specified cannot appear by accident, and an echoed expression is visibly different from
  an evaluated one, so echo and evaluation are distinguishable in one response.
* **path traversal** — the payload targets a file whose *content* has a stable signature. The
  question is whether that signature comes back, not whether the path was accepted: an
  application that prints the path in an error message answers "no".

None of these changes state, authenticates, or carries a destructive or exfiltrating effect. They
are sent through the scope-enforcing broker as read-only requests like any other.
"""
from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field

# A lower-case alphanumeric token: survives URL encoding, hostname parsing and HTML parsing
# unchanged, so "did the marker come back" is never confused by a transport transformation.
_MARKER = re.compile(r"wh[0-9a-f]{10,12}\Z")

# Two primes, so the product is distinctive and cannot plausibly occur in a page by chance. The
# caller chooses them, which is the whole point: the server returning 62615533 means the server
# evaluated an expression this probe supplied.
SSTI_FACTORS = (7919, 7907)
SSTI_PRODUCT = SSTI_FACTORS[0] * SSTI_FACTORS[1]        # 62615533

# One request can only carry one value per parameter, so the SSTI probe packs one expression per
# engine family and the oracle reports which family evaluated it.
SSTI_SYNTAXES = (
    ("jinja", "{{%d*%d}}"),           # Jinja2, Twig, Nunjucks, Liquid
    ("el", "${%d*%d}"),               # FreeMarker, JSP EL, Thymeleaf, Velocity
    ("hash", "#{%d*%d}"),             # Ruby interpolation, JSF, Slim
)

# Traversal depth: enough to reach the filesystem root from a typical nested handler, without
# being so long that a path-length limit rejects it outright.
TRAVERSAL_DEPTH = 6
# Files whose CONTENT has a stable, recognisable signature. The oracle reports which signature
# matched and never the content itself.
TRAVERSAL_TARGETS = (
    ("unix_passwd", "etc/passwd", (re.compile(r"^root:[^:\n]*:0:0:", re.M),)),
    ("windows_ini", "Windows/win.ini", (re.compile(r"(?i)^\[(?:fonts|extensions|mci extensions)\]", re.M),)),
)


class ProbeError(ValueError):
    """The probe could not be built for this target."""


def new_marker(nonce: str | None = None) -> str:
    """A unique, transport-stable token. Lower case so hostname parsing cannot alter it."""
    marker = "wh" + (nonce or uuid.uuid4().hex)[:10].lower()
    if not _MARKER.fullmatch(marker):
        raise ProbeError("generated marker is not transport-stable: " + marker)
    return marker


@dataclass(frozen=True)
class Probe:
    """A payload, the marker that identifies it, and whatever the oracle needs to judge it."""
    kind: str
    marker: str
    payload: str
    detail: dict = field(default_factory=dict)


def open_redirect_probe(nonce: str | None = None) -> Probe:
    """A redirect destination on a reserved host that can never resolve or belong to anyone.

    ``.invalid`` is reserved by RFC 2606, so the payload cannot name a real third party and a
    server that follows it reaches nothing. The oracle asks only whether the response's
    ``Location`` *hostname* became this host.
    """
    marker = new_marker(nonce)
    host = marker + ".invalid"
    return Probe("open_redirect", marker, "https://" + host + "/cb",
                 {"probe_host": host, "scheme": "https"})


def ssti_probe(nonce: str | None = None) -> Probe:
    """One expression per template-engine family, each fenced by its own marker.

    The fence is what makes the result decidable: the oracle looks for
    ``<marker><tag>-<product>-<marker><tag>``, so the product has to appear *where the expression
    was*, not merely somewhere in the page.
    """
    marker = new_marker(nonce)
    left, right = SSTI_FACTORS
    segments, expected, literals = [], {}, {}
    for tag, template in SSTI_SYNTAXES:
        fence = marker + tag
        expression = template % (left, right)
        segments.append(f"{fence}-{expression}-{fence}")
        expected[tag] = f"{fence}-{SSTI_PRODUCT}-{fence}"
        literals[tag] = f"{fence}-{expression}-{fence}"
    return Probe("ssti", marker, " ".join(segments),
                 {"expected": expected, "literals": literals, "product": SSTI_PRODUCT,
                  "factors": list(SSTI_FACTORS)})


def path_traversal_probe(target: str = "unix_passwd", *, depth: int = TRAVERSAL_DEPTH) -> Probe:
    """A traversal to a file whose content signature the oracle can recognise.

    Only the *signature match* is reported, never the file's content: the question this answers is
    "can the application be made to read a file outside its document root", and the answer needs a
    signature, not a copy.
    """
    chosen = next((item for item in TRAVERSAL_TARGETS if item[0] == target), None)
    if chosen is None:
        raise ProbeError("unknown traversal target: " + str(target))
    name, relative, _patterns = chosen
    if not 1 <= int(depth) <= 12:
        raise ProbeError("traversal depth must be between 1 and 12")
    payload = "../" * int(depth) + relative
    # The marker is not in the payload: a traversal probe is judged by the FILE's signature, not
    # by reflection, so there is nothing to mark. It identifies the probe in the record instead.
    return Probe("path_traversal", new_marker(), payload,
                 {"target": name, "relative_path": relative, "depth": int(depth)})


def traversal_signatures(target: str):
    """The compiled content signatures for a traversal target."""
    chosen = next((item for item in TRAVERSAL_TARGETS if item[0] == target), None)
    if chosen is None:
        raise ProbeError("unknown traversal target: " + str(target))
    return chosen[2]


PROBES = {
    "open_redirect": open_redirect_probe,
    "ssti": ssti_probe,
    "path_traversal": path_traversal_probe,
}

# Which parameter carries a class's signal, by NAME. Probing every parameter for every class would
# be the blind spraying this planner exists to avoid, so a class with a parameter-shaped signal
# declares the names that suggest it, in priority order. The planner uses this to decide whether a
# hypothesis is worth proposing at all; the executor uses it to pick the same parameter the planner
# had in mind, which is why it lives here once rather than in both.
PARAMETER_HINTS = {
    "open_redirect": ("redirect_uri", "redirecturl", "redirect", "returnurl", "return_to",
                      "return", "continue", "destination", "dest", "goto", "callback", "next",
                      "forward", "target", "url", "back"),
    "path_traversal": ("filepath", "filename", "file", "template", "document", "doc", "download",
                       "attachment", "include", "resource", "report", "path", "page", "view",
                       "load"),
}
# SSTI has no name signal -- any parameter rendered back into a page is a candidate sink -- so it
# is generated for any parameter that is not one of these structural ones.
SSTI_EXCLUDED = ("id", "uuid", "guid", "limit", "offset", "sort", "order", "count", "page",
                 "per_page", "cursor", "format", "lang", "locale")


def parameter_hint(name: str, kind: str) -> str | None:
    """The hint that ``name`` matched for ``kind``, or ``None``. First match wins, in priority order."""
    lowered = str(name or "").lower()
    if kind == "ssti":
        return None if lowered in SSTI_EXCLUDED else "rendered-parameter"
    return next((hint for hint in PARAMETER_HINTS.get(kind, ()) if hint in lowered), None)


def choose_probe_parameter(names, kind: str):
    """Pick the parameter a ``kind`` probe should carry, deterministically.

    Returns ``(name, matched_hint)`` or ``None``. Ordering is by hint priority and then
    alphabetical, so the same surface yields the same request on a repeat run -- which is what
    lets the planner recognise a test it has already performed.
    """
    scored = []
    for name in sorted({str(item or "").strip() for item in names or () if str(item or "").strip()}):
        hint = parameter_hint(name, kind)
        if hint is None:
            continue
        hints = PARAMETER_HINTS.get(kind, ())
        rank = hints.index(hint) if hint in hints else len(hints)
        scored.append((rank, name, hint))
    if not scored:
        return None
    scored.sort()
    return scored[0][1], scored[0][2]
