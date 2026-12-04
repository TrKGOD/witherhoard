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

from core.redaction import is_sensitive_name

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


def open_redirect_probe_host(marker: str) -> str:
    """The host an open-redirect probe sends people to, derived from the marker alone.

    One definition shared by the probe builder and the resolver that judges it, so the host the
    oracle compares the `Location` header against is never a separate, caller-supplied opinion
    about where the probe pointed.
    """
    if not _MARKER.fullmatch(str(marker or "")):
        raise ProbeError("a redirect probe host needs a transport-stable marker: " + str(marker))
    return marker + ".invalid"


def open_redirect_probe(nonce: str | None = None) -> Probe:
    """A redirect destination on a reserved host that can never resolve or belong to anyone.

    ``.invalid`` is reserved by RFC 2606, so the payload cannot name a real third party and a
    server that follows it reaches nothing. The oracle asks only whether the response's
    ``Location`` *hostname* became this host.
    """
    marker = new_marker(nonce)
    host = open_redirect_probe_host(marker)
    return Probe("open_redirect", marker, "https://" + host + "/cb",
                 {"probe_host": host, "scheme": "https"})


def ssti_expectations(marker: str) -> dict:
    """What an SSTI probe carrying ``marker`` must look like, derived from the marker alone.

    This is the single definition of the probe's arithmetic and of both fenced forms, so the
    builder that sends the probe and the resolver that judges it cannot drift apart. It is a pure
    function of the marker: nothing a caller says can change what counts as evaluated.

    Two forms per engine family, and the distinction between them is the whole test:

    * ``literals[tag]`` -- the expression as it was SENT. Seeing it back means the application
      echoed the probe without evaluating it, which REFUTES template injection.
    * ``expected[tag]`` -- the expression REPLACED BY ITS PRODUCT. Only a server that evaluated
      the expression can produce this, so it is the only form that supports a finding.

    Confusing the two is a false-positive path: nominating the literal form as the expected one
    turns every page that merely reflects the payload into a confirmed finding.
    """
    if not _MARKER.fullmatch(str(marker or "")):
        raise ProbeError("ssti expectations need a transport-stable marker: " + str(marker))
    left, right = SSTI_FACTORS
    segments, expected, literals = [], {}, {}
    for tag, template in SSTI_SYNTAXES:
        fence = marker + tag
        expression = template % (left, right)
        segments.append(f"{fence}-{expression}-{fence}")
        expected[tag] = f"{fence}-{SSTI_PRODUCT}-{fence}"
        literals[tag] = f"{fence}-{expression}-{fence}"
    return {"payload": " ".join(segments), "expected": expected, "literals": literals,
            "product": SSTI_PRODUCT, "factors": list(SSTI_FACTORS)}


def ssti_probe(nonce: str | None = None) -> Probe:
    """One expression per template-engine family, each fenced by its own marker.

    The fence is what makes the result decidable: the oracle looks for
    ``<marker><tag>-<product>-<marker><tag>``, so the product has to appear *where the expression
    was*, not merely somewhere in the page.
    """
    marker = new_marker(nonce)
    detail = ssti_expectations(marker)
    return Probe("ssti", marker, detail.pop("payload"), detail)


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


def traversal_target_for_payload(payload: str) -> str:
    """Which traversal target ``payload`` actually asked for, by its own trailing path.

    A traversal verdict is "the response carries the content signature of file X", so the file the
    request asked for and the signature it is judged against have to be the same file. Deriving
    the target from the payload is what makes that true by construction: there is no second,
    caller-supplied opinion about which file was requested, so a payload for one target cannot be
    judged against another's signature.
    """
    text = str(payload or "").replace("\\", "/")
    for name, relative, _patterns in TRAVERSAL_TARGETS:
        if text.endswith(relative):
            return name
    raise ProbeError("the payload does not ask for any known traversal target: " + str(payload))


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


#: How many parameters of one endpoint a single class will probe. Testing every parameter of a
#: wide endpoint is how a scanner turns one finding into a hundred requests, so the ranking below
#: decides which are worth it and this caps the rest. Raise it deliberately, with the request
#: budget in view -- it multiplies requests per endpoint, not per engagement.
MAX_PROBED_PARAMETERS = 4

# Whether a probe can be carried in a parameter called ``name``. TWO rules, and they belong
# in one place: the planner applied only the second while the executor applied both, so the
# planner could propose a hypothesis naming a parameter no executor would ever send. That
# was then recorded against the endpoint as the parameter `no longer` being an observed,
# non-sensitive one -- true of neither the parameter nor the endpoint -- and the parameter was
# never probed while coverage counted the endpoint as attempted.
#
# * the name must sit in a query string without needing escaping rules of its own, because
#   that is where every automated probe's payload goes;
# * the name must not be one whose value the evidence pipeline redacts: probing a credential
#   parameter is wrong, and `_safe_url` would replace the value before the oracle saw it.
SAFE_PARAMETER_NAME = re.compile(r"[A-Za-z0-9_.\[\]-]{1,64}")


def probeable_parameter(name) -> bool:
    """True if a probe can be carried in a parameter called ``name``."""
    text = str(name or "").strip()
    return (bool(text) and SAFE_PARAMETER_NAME.fullmatch(text) is not None
            and not is_sensitive_name(text))


def probe_parameters(names, kind: str, limit: int = MAX_PROBED_PARAMETERS) -> list:
    """Every parameter worth carrying a ``kind`` probe, best first.

    Returns ``[(name, matched_hint), ...]``. Ordering is by hint priority and then alphabetical,
    so the same surface yields the same requests on a repeat run -- which is what lets the planner
    recognise a test it has already performed.

    Probing only the best-ranked parameter was a real recall ceiling: an endpoint taking both
    ``page`` and ``file`` got one traversal probe, and whichever parameter lost the ranking was
    never tested at all. The planner now proposes one hypothesis per parameter, so each is its own
    test with its own evidence, and `limit` keeps a wide endpoint from flooding the budget.
    """
    cleaned = sorted({str(item or "").strip() for item in names or ()
                      if probeable_parameter(item)})
    hints = PARAMETER_HINTS.get(kind, ())
    scored = []
    for name in cleaned:
        hint = parameter_hint(name, kind)
        if hint is None:
            continue
        rank = hints.index(hint) if hint in hints else len(hints)
        scored.append((rank, name, hint))
    scored.sort()
    return [(name, hint) for _rank, name, hint in scored[:max(0, int(limit))]]


def choose_probe_parameter(names, kind: str):
    """The single best parameter for a ``kind`` probe, or ``None``.

    Kept as the one-parameter view of `probe_parameters`, so both answers come from one ranking.
    """
    ranked = probe_parameters(names, kind, limit=1)
    return ranked[0] if ranked else None
