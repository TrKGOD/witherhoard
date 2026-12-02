"""A purpose-built vulnerable application with declared ground truth.

Juice Shop, DVWA, crAPI and WebGoat need a container runtime, which this project's development
environment does not have, and a benchmark whose target cannot be started is a benchmark that
cannot be run. This is the alternative the brief allows: a local application built *for* specific
vulnerability classes, with the answer written down next to it, so precision and recall are
measured against a known truth rather than against the pipeline's own opinion.

Every route is one of three things, and :data:`GROUND_TRUTH` says which:

* **vulnerable** — the class really is present and a correct tester must confirm it;
* **safe** — the same shape, correctly defended, and a correct tester must refute it;
* **trap** — the shape that makes a careless tester report a finding that is not there. These are
  the rows that make the precision number mean something:

  - ``/trap/redirect`` echoes the supplied URL *inside a same-origin ``Location``*, so a substring
    check on the header confirms an open redirect that does not exist;
  - ``/trap/render`` prints the number 62616133 in the page, so an oracle looking for the product
    anywhere rather than between its fences confirms template injection that does not exist;
  - ``/trap/file`` reports the path it refused, so an oracle that trusts a 200 and an echoed path
    confirms a traversal that did not read anything;
  - ``/trap/echo`` reflects input unencoded into a JSON body, where no markup can execute.

Nothing here is reachable from outside the loopback interface, and the "files" it serves are
fixtures in this module -- the lab never reads the host's real ``/etc/passwd``.
"""
from __future__ import annotations

import json
from html import escape
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, quote, urlsplit

from core.probes import SSTI_PRODUCT

# What a correct tester must conclude for each (category, path). "SUPPORTED" means the class is
# really present; "REFUTED" means it is really absent. Anything a run reports that disagrees with
# this table is a measured error, not a judgement call.
GROUND_TRUTH = {
    ("open_redirect", "/go"): "SUPPORTED",
    ("open_redirect", "/safe/go"): "REFUTED",
    ("open_redirect", "/trap/redirect"): "REFUTED",
    ("ssti", "/render"): "SUPPORTED",
    ("ssti", "/safe/render"): "REFUTED",
    ("ssti", "/trap/render"): "REFUTED",
    ("path_traversal", "/download"): "SUPPORTED",
    ("path_traversal", "/safe/download"): "REFUTED",
    ("path_traversal", "/trap/file"): "REFUTED",
    ("xss", "/echo"): "SUPPORTED",
    ("xss", "/safe/echo"): "REFUTED",
    ("xss", "/trap/echo"): "REFUTED",
}

# The parameter each route reads, so the benchmark can register the same surface the crawler would
# have discovered. The names are chosen to match the planner's hint lists, which is realistic:
# these are the names real applications use.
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
    "/echo": "q",
    "/safe/echo": "q",
    "/trap/echo": "q",
}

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
    import re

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

    def do_GET(self):                                   # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query, keep_blank_values=True)
        value = (query.get(ROUTES.get(path, "q")) or [""])[0]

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
                f'<a href="{route}?{param}=x">{route}</a> ' for route, param in sorted(ROUTES.items()))
            self._page("<h1>Synthetic vulnerable lab</h1>" + links)
        else:
            self._send("not found\n", status=404, content_type="text/plain; charset=utf-8")

    def log_message(self, *_):                          # noqa: N802 - silence the access log
        return None
