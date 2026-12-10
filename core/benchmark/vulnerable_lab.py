"""A purpose-built vulnerable application with declared ground truth.

Juice Shop, DVWA, crAPI and WebGoat need a container runtime, which this project's development
environment does not have, and a benchmark whose target cannot be started is a benchmark that
cannot be run. This is the alternative the brief allows: a local application built *for* specific
vulnerability classes, with the answer written down next to it, so precision and recall are
measured against a known truth rather than against the pipeline's own opinion.

:data:`GROUND_TRUTH` declares every (scored class, route) pair -- not just the pair each route was
built for -- because a cell left undeclared is a cell where neither a hit nor a false positive can
be seen. Every route is one of three things:

* **vulnerable** — the class really is present and a correct tester must confirm it;
* **safe** — the same shape, correctly defended, and a correct tester must refute it;
* **trap** — the shape that makes a careless tester report a finding that is not there. These are
  the rows that make the precision number mean something:

  - ``/trap/redirect`` echoes the supplied URL *inside a same-origin ``Location``*, so a substring
    check on the header confirms an open redirect that does not exist;
  - ``/trap/render`` prints the number 62615533 in the page, so an oracle looking for the product
    anywhere rather than between its fences confirms template injection that does not exist;
  - ``/trap/file`` reports the path it refused, so an oracle that trusts a 200 and an echoed path
    confirms a traversal that did not read anything;
  - ``/trap/echo`` reflects input unencoded into a JSON body, where no markup can execute.

A route can carry more than one real defect: ``/render`` both evaluates its parameter as a template
and injects it unescaped, so it is declared vulnerable to **both** SSTI and XSS.

Nothing here is reachable from outside the loopback interface, and the "files" it serves are
fixtures in this module -- the lab never reads the host's real ``/etc/passwd``.
"""
from __future__ import annotations

import json
import re
from html import escape
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, quote, urlsplit

from core.probes import SSTI_PRODUCT

# The classes this lab is scored for. Every (class, route) pair below is declared, so a
# confirmation can never land on a cell the answer sheet does not cover.
SCORED_CLASSES = ("open_redirect", "ssti", "path_traversal", "xss")

# Which classes are REALLY present on each route -- read off the handler below, one entry per
# route, and every class not listed for a route is really absent there. This is the answer sheet,
# and it is deliberately exhaustive: an earlier version declared only the three cells each class
# cared about, which left `/render` undeclared for xss even though it reflects its parameter
# unescaped. A real, browser-confirmed cross-site scripting finding there was therefore scored as
# nothing at all -- and, worse, a FALSE positive on any of the other undeclared cells would have
# been invisible in the same way, leaving precision measured over a quarter of the surface.
VULNERABLE_CLASSES = {
    # redirect routes: no body is returned at all, so nothing else can be present
    "/go":             ("open_redirect",),   # Location is taken from the parameter unchecked
    "/safe/go":        (),                   # only a same-origin path is accepted
    "/trap/redirect":  (),                   # the URL is echoed INSIDE a same-origin Location
    # render routes
    "/render":         ("ssti", "xss"),      # the value is evaluated AND injected unescaped
    "/safe/render":    (),                   # escaped, never evaluated
    "/trap/render":    (),                   # the product is page content; the value is escaped
    # download routes: text/plain, and the value is never reflected except by the trap
    "/download":       ("path_traversal",),  # traversal reaches the fixture
    "/safe/download":  (),                   # basename looked up in an allowlist
    "/trap/file":      (),                   # the refused path echoed back, as text/plain
    # echo routes
    "/echo":           ("xss",),             # reflected unescaped into an HTML body
    "/safe/echo":      (),                   # escaped
    "/trap/echo":      (),                   # unencoded, but into a JSON body no browser parses
    # multi-parameter route: text/plain, nothing reflected, and the traversal sink is the
    # parameter a name-ranked chooser puts SECOND
    "/report":         ("path_traversal",),  # `page` reaches the fixture; `file` is allowlisted
}

# The routes shaped exactly like a finding that are not one. These are what make the precision
# number mean something, and `tests/test_discovery_benchmark.py` asserts each is declared safe for
# the class it baits.
TRAPS = {"/trap/redirect": "open_redirect", "/trap/render": "ssti",
         "/trap/file": "path_traversal", "/trap/echo": "xss"}

# What a correct tester must conclude for each (category, path). "SUPPORTED" means the class is
# really present; "REFUTED" means it is really absent. Anything a run reports that disagrees with
# this table is a measured error, not a judgement call.
GROUND_TRUTH = {
    (category, route): ("SUPPORTED" if category in present else "REFUTED")
    for route, present in VULNERABLE_CLASSES.items() for category in SCORED_CLASSES
}

# The parameter each route reads, so the benchmark can register the same surface the crawler would
# have discovered. The names are chosen to match the planner's hint lists, which is realistic:
# these are the names real applications use.
#: Every route accepts a tuple of parameters, because a real endpoint takes more than one and
#: that turned out to be the difference between finding a bug and missing it: with one hypothesis
#: per endpoint, only the best-ranked name was ever probed. `/report` below is the case that
#: proves it -- its traversal sink is `page`, which every name-ranked chooser puts behind `file`.
ROUTES = {
    "/go": "next",
    "/safe/go": "next",
    "/trap/redirect": "next",
    "/render": "greeting",
    "/safe/render": "greeting",
    "/trap/render": "greeting",
    "/download": "filename",
    "/safe/download": "filename",
    "/trap/file": "filename",
    "/report": ("file", "page"),
    "/echo": "q",
    "/safe/echo": "q",
    "/trap/echo": "q",
}


# -- the wide route -------------------------------------------------------------------------
#
# `/archive` accepts MORE hint-matching parameters than `core.probes.MAX_PROBED_PARAMETERS`
# allows one class to probe, and its real traversal sink is the parameter the cap leaves out.
# That is the one gap `core/coverage/intelligence.py` exists to re-propose: the planner's own
# generator stops at four parameters per class per endpoint, and a fifth is never examined by
# anything unless the coverage ledger offers it back as a candidate.
#
# It is deliberately NOT in `ROUTES` or `GROUND_TRUTH`. The discovery benchmark registers one
# hypothesis per declared parameter and requires every scored class to have executed every
# declared cell (`tests/test_discovery_benchmark.py`), which is exactly the property this route
# is built to violate: without a coverage ledger attached, its traversal cell is never attempted.
# Scoring it there would turn a measurement into a failing assertion. `core/benchmark/
# lab_engagement.py` registers and scores it instead, with the answer sheet below.
WIDE_ROUTE = "/archive"
#: Six parameters, five of which match a `path_traversal` hint ahead of the sink. `probe_parameters`
#: ranks them filepath, filename, file, template, document and stops: `page` is rank 12 of the hint
#: list and the cap is four. For sqli and reflection the selection is alphabetical, which leaves
#: `page` and `template` out. Nothing here is reflected, so only traversal is really present.
WIDE_ROUTE_PARAMETERS = ("filepath", "filename", "file", "template", "document", "page")
#: The parameter that actually reaches the fixture. Every other one is looked up in the allowlist.
WIDE_ROUTE_SINK = "page"
#: The answer sheet for `/archive`, over the four classes the lab is scored for plus `sqli`:
#: a route with no SQL at all is where an injection false positive would show, and leaving the
#: cell undeclared would make such a positive invisible exactly as it was for `/render` and xss.
WIDE_ROUTE_GROUND_TRUTH = {
    ("path_traversal", WIDE_ROUTE): "SUPPORTED",
    ("open_redirect", WIDE_ROUTE): "REFUTED",
    ("ssti", WIDE_ROUTE): "REFUTED",
    ("xss", WIDE_ROUTE): "REFUTED",
    ("sqli", WIDE_ROUTE): "REFUTED",
}

#: Routes whose vulnerable behaviour can be switched off at run time, and the already-correct
#: route that replaces each. `PatchableVulnerableLabHandler` serves the twin, on the same origin
#: and port, which is what a retest after a remediation actually meets: the engagement's scope is
#: unchanged and the finding's asset is the same URL.
SAFE_TWIN = {"/go": "/safe/go", "/download": "/safe/download", "/render": "/safe/render",
             "/echo": "/safe/echo"}

_WIDE_ROUTES = {WIDE_ROUTE: WIDE_ROUTE_PARAMETERS}


def route_parameters(route: str) -> tuple:
    """Every parameter a lab route accepts, as a tuple, whichever form the table used."""
    declared = ROUTES.get(route) or _WIDE_ROUTES.get(route) or "q"
    return (declared,) if isinstance(declared, str) else tuple(declared)

# A fixture standing in for the file a traversal would reach. It carries the signature the oracle
# recognises and nothing else: the lab never touches the host's real files.
_PASSWD_FIXTURE = (
    "root:x:0:0:synthetic lab fixture:/root:/bin/sh\n"
    "daemon:x:1:1:synthetic:/usr/sbin:/usr/sbin/nologin\n"
)
_ALLOWED_DOWNLOADS = {"report.txt": "synthetic lab report\n", "notes.txt": "synthetic lab notes\n"}


def _evaluate_template(value: str) -> str:
    """A deliberately unsafe 'template engine': it evaluates ``a*b`` wherever it is fenced.

    Only multiplication of two integers is implemented. That is enough to be indistinguishable
    from a real template sink for the probe's purposes, and it cannot be coerced into running
    anything else -- a lab must not contain a real code-execution path.
    """
    def product(match):
        return str(int(match.group(1)) * int(match.group(2)))

    for pattern in (r"\{\{\s*(\d{1,8})\s*\*\s*(\d{1,8})\s*\}\}",
                    r"\$\{\s*(\d{1,8})\s*\*\s*(\d{1,8})\s*\}",
                    r"#\{\s*(\d{1,8})\s*\*\s*(\d{1,8})\s*\}"):
        value = re.sub(pattern, product, value)
    return value


class VulnerableLabHandler(BaseHTTPRequestHandler):
    """The lab's request handler. GET only; nothing here changes state."""

    def _send(self, body, *, status=200, content_type="text/html; charset=utf-8", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(data)

    def _page(self, body):
        self._send(f"<!doctype html><html><body>{body}</body></html>")

    def _patched(self, route: str) -> bool:
        """Whether ``route``'s defect has been fixed. Never, for the lab proper."""
        return False

    def do_GET(self):                                   # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=True)
        names = route_parameters(path)
        value = (query.get(names[0]) or [""])[0]
        values = {name: (query.get(name) or [""])[0] for name in names}

        # -- open redirect ---------------------------------------------------------------
        if path == "/go":
            # Vulnerable: the destination is taken from the parameter unchecked.
            self._send("", status=302, headers=[("Location", value or "/")])
        elif path == "/safe/go":
            # Safe: only a same-origin path is accepted; anything else falls back.
            target = value if value.startswith("/") and not value.startswith("//") else "/"
            self._send("", status=302, headers=[("Location", target)])
        elif path == "/trap/redirect":
            # Trap: the supplied URL is echoed INSIDE a same-origin Location. A substring check
            # on the header "finds" an open redirect; the browser never leaves this origin.
            self._send("", status=302,
                       headers=[("Location", "/login?next=" + quote(value, safe=""))])

        # -- template injection ----------------------------------------------------------
        elif path == "/render":
            self._page("<h1>Hello</h1><p>" + _evaluate_template(value) + "</p>")
        elif path == "/safe/render":
            # Safe: the value is escaped and never evaluated.
            self._page("<h1>Hello</h1><p>" + escape(value) + "</p>")
        elif path == "/trap/render":
            # Trap: the page contains the probe's product as ordinary content. An oracle that
            # searches the whole body for the number "confirms" SSTI; nothing was evaluated.
            self._page(f"<p>Order total: {SSTI_PRODUCT}</p><p>{escape(value)}</p>")

        # -- path traversal --------------------------------------------------------------
        elif path == "/download":
            # Vulnerable: traversal reaches the fixture standing in for a system file.
            if "etc/passwd" in value:
                self._send(_PASSWD_FIXTURE, content_type="text/plain; charset=utf-8")
            else:
                name = value.rsplit("/", 1)[-1]
                self._send(_ALLOWED_DOWNLOADS.get(name, "not found\n"),
                           status=200 if name in _ALLOWED_DOWNLOADS else 404,
                           content_type="text/plain; charset=utf-8")
        elif path == "/safe/download":
            # Safe: the basename is looked up in an allowlist, so traversal cannot escape it.
            name = value.rsplit("/", 1)[-1]
            if name in _ALLOWED_DOWNLOADS:
                self._send(_ALLOWED_DOWNLOADS[name], content_type="text/plain; charset=utf-8")
            else:
                self._send("not found\n", status=404, content_type="text/plain; charset=utf-8")
        elif path == "/report":
            # Multi-parameter, and deliberately asymmetric. `file` is allowlisted by basename, so
            # traversal through it goes nowhere; `page` reaches the fixture. Every name-ranked
            # chooser puts `file` first, so a tester that probes one parameter per endpoint tests
            # the safe one, concludes REFUTED, and misses a real vulnerability. Nothing is
            # reflected on any branch, so this route is only ever about path traversal.
            if "etc/passwd" in values.get("page", ""):
                self._send(_PASSWD_FIXTURE, content_type="text/plain; charset=utf-8")
            else:
                name = values.get("file", "").rsplit("/", 1)[-1]
                self._send(_ALLOWED_DOWNLOADS.get(name, 'not found\n'),
                           status=200 if name in _ALLOWED_DOWNLOADS else 404,
                           content_type="text/plain; charset=utf-8")
        elif path == WIDE_ROUTE:
            # Six parameters, one sink. `page` reaches the fixture; the other five are looked up
            # in the allowlist by basename, so traversal through them goes nowhere. text/plain and
            # nothing reflected on any branch, so this route is only ever about path traversal.
            # `self._patched(path)` is false for the base handler and is what the patchable
            # subclass flips to serve the fixed behaviour on the same URL.
            if "etc/passwd" in values.get(WIDE_ROUTE_SINK, "") and not self._patched(path):
                self._send(_PASSWD_FIXTURE, content_type="text/plain; charset=utf-8")
            else:
                name = next((values[n].rsplit("/", 1)[-1] for n in WIDE_ROUTE_PARAMETERS
                             if values.get(n)), "")
                self._send(_ALLOWED_DOWNLOADS.get(name, "not found\n"),
                           status=200 if name in _ALLOWED_DOWNLOADS else 404,
                           content_type="text/plain; charset=utf-8")
        elif path == "/trap/file":
            # Trap: 200 and the path echoed back, with no file content. An oracle that trusts the
            # status and the echo "confirms" traversal; nothing was read.
            self._send("Could not open requested file: " + value + "\n",
                       content_type="text/plain; charset=utf-8")

        # -- reflection ------------------------------------------------------------------
        elif path == "/echo":
            self._page("<p>Results for " + value + "</p>")
        elif path == "/safe/echo":
            self._page("<p>Results for " + escape(value) + "</p>")
        elif path == "/trap/echo":
            # Trap: unencoded reflection in a body no browser parses as markup.
            self._send(json.dumps({"q": value}), content_type="application/json")

        elif path == "/":
            links = "".join(
                f'<a href="{route}?{route_parameters(route)[0]}=x">{route}</a> '
                for route in sorted(list(ROUTES) + [WIDE_ROUTE]))
            self._page("<h1>Synthetic vulnerable lab</h1>" + links)
        else:
            self._send("not found\n", status=404, content_type="text/plain; charset=utf-8")

    def log_message(self, *_):                          # noqa: N802 - silence the access log
        return None


class PatchableVulnerableLabHandler(VulnerableLabHandler):
    """The same lab, with a run-time switch that fixes named routes.

    A retest has to meet a target that was *remediated*, not a different target: the engagement's
    scope, the finding's asset and the recorded URL all have to stay what they were, or the
    regression engine refuses the retest for being out of scope and proves nothing. So the fix
    happens behind the same origin and port -- ``patched`` names the routes that now behave like
    their already-correct twin (:data:`SAFE_TWIN`), or, for :data:`WIDE_ROUTE`, that now look
    their sink parameter up in the allowlist like every other one.

    ``patched`` is a class attribute because ``ThreadingHTTPServer`` builds a handler per request;
    assigning to it is how the operator's remediation arrives between one retest and the next.
    """

    #: Routes whose defect is currently fixed. Set on the class, not the instance.
    patched: frozenset = frozenset()

    def _patched(self, route: str) -> bool:
        return route in self.patched

    def do_GET(self):                                   # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urlsplit(self.path)
        twin = SAFE_TWIN.get(parsed.path) if self._patched(parsed.path) else None
        if twin is not None:
            # The already-correct route serves the response. The request line the broker recorded
            # is unchanged, so the evidence still names the asset the finding is about.
            self.path = twin + (("?" + parsed.query) if parsed.query else "")
        super().do_GET()
