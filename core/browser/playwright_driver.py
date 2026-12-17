"""Optional Playwright-backed browser drivers.

Two real-browser backends live here, sharing one browser lifecycle:

* :class:`PlaywrightBrowserDriver` implements :class:`~core.browser.runner.BrowserDriver` for
  discovery -- routes, network endpoints and forms.
* :class:`PlaywrightExecutionDriver` implements :class:`~core.browser.execution.ExecutionDriver`,
  which observes whether an injected payload's script *ran*. That is the only evidence that can
  confirm reflected XSS; see :mod:`core.browser.execution`.

Both are deliberately constrained to the engagement scope: every request is routed through an
origin guard that aborts out-of-scope traffic, downloads and service workers are disabled,
navigation is headless, and resource/time limits are bounded.

Playwright is an optional dependency; the import is lazy so the rest of the engine (and CI) never
requires it. The real-browser paths are exercised by end-to-end tests that CI runs with
``WITHERHOARD_REQUIRE_BROWSER=1``, so they fail there rather than skipping.
"""
from __future__ import annotations

from core.browser.execution import (EXECUTED, FAILED, NOT_EXECUTED, TIMED_OUT,
                                    ExecutionObservation)
from core.browser.runner import PageObservation
from core.browser.scope import OriginScope

_DEFAULT_CHALLENGE_SELECTORS = (
    'iframe[src*="captcha"]', '[data-sitekey]', 'input[autocomplete="one-time-code"]',
    'input[name*="otp" i]', 'input[name*="mfa" i]', 'input[name*="2fa" i]',
)


class _PlaywrightLifecycle:
    """Lazy browser start/stop shared by the drivers below, so neither duplicates it."""

    def __init__(self, *, headless: bool = True, playwright_factory=None) -> None:
        self.headless = bool(headless)
        self._playwright_factory = playwright_factory
        self._pw = None
        self._browser = None

    def _ensure_browser(self):
        if self._browser is not None:
            return
        if self._playwright_factory is not None:
            factory = self._playwright_factory
        else:
            try:
                from playwright.sync_api import sync_playwright
            except ImportError as exc:  # pragma: no cover - optional dependency
                raise RuntimeError(
                    "Install the optional Playwright dependency to use the browser driver"
                ) from exc
            factory = sync_playwright
        self._pw = factory().start()
        self._browser = self._pw.chromium.launch(headless=self.headless)

    def close(self) -> None:
        if self._browser is not None:
            try:
                self._browser.close()
            finally:
                self._browser = None
        if self._pw is not None:
            try:
                self._pw.stop()
            finally:
                self._pw = None


class PlaywrightBrowserDriver(_PlaywrightLifecycle):
    def __init__(self, origin_scope: OriginScope, *, headless: bool = True,
                 timeout_ms: int = 15000, session_headers: dict | None = None,
                 request_handler=None, max_requests: int = 400,
                 challenge_selectors=_DEFAULT_CHALLENGE_SELECTORS,
                 playwright_factory=None) -> None:
        super().__init__(headless=headless, playwright_factory=playwright_factory)
        self.scope = origin_scope
        self.timeout_ms = min(max(int(timeout_ms), 1000), 60000)
        self.session_headers = dict(session_headers or {})
        self.request_handler = request_handler
        self.max_requests = min(max(int(max_requests), 1), 5000)
        self._requests_seen = 0
        self._budget_exhausted_recorded = False
        self.challenge_selectors = tuple(challenge_selectors)

    def navigate(self, url: str) -> PageObservation:
        allowed, reason = self.scope.check(url)
        if not allowed:
            return PageObservation(url=url, error="refused_out_of_scope: " + str(reason))
        self._ensure_browser()
        context = self._browser.new_context(accept_downloads=False, service_workers="block",
                                             ignore_https_errors=False)
        if self.session_headers:
            context.set_extra_http_headers(self.session_headers)
        captured: list[dict] = []

        def guard(route):
            target = route.request.url
            method = str(route.request.method).upper()
            if self._requests_seen >= self.max_requests:
                if not self._budget_exhausted_recorded:
                    captured.append({"url": target, "method": method,
                                     "resource_type": route.request.resource_type,
                                     "blocked": True, "block_reason": "request_budget_exhausted"})
                    self._budget_exhausted_recorded = True
                route.abort()
                return
            self._requests_seen += 1
            if not self.scope.allows(target):
                captured.append({"url": target, "method": method,
                                 "resource_type": route.request.resource_type,
                                 "blocked": True, "block_reason": "out_of_scope"})
                route.abort()
                return
            if method not in {"GET", "OPTIONS"}:
                captured.append({"url": target, "method": method,
                                 "resource_type": route.request.resource_type,
                                 "blocked": True, "block_reason": "read_only_method_blocked"})
                route.abort()
                return
            if self.request_handler is None:
                route.continue_()
                return
            try:
                # Broker transport receives only URL + method, never page-controlled headers/bodies.
                result = self.request_handler(target, method)
                status = int(result.get("status_code") or 0)
                if not 100 <= status <= 599:
                    raise ValueError("broker returned no HTTP status")
                raw_headers = result.get("response_headers") or {}
                allowed_headers = {
                    "content-type", "content-security-policy", "x-content-type-options",
                    "cache-control", "access-control-allow-origin",
                    "access-control-allow-credentials", "access-control-allow-methods",
                    "access-control-allow-headers", "referrer-policy", "strict-transport-security",
                }
                safe_headers = {
                    str(key).lower(): str(value) for key, value in raw_headers.items()
                    if str(key).lower() in allowed_headers
                }
                captured.append({
                    "url": target, "method": method, "status": status,
                    "resource_type": route.request.resource_type,
                    "headers": {name: "" for name in safe_headers},
                    "content_type": safe_headers.get("content-type"),
                    "initiator": None, "action": "brokered",
                    "evidence_refs": list(result.get("evidence_refs", [])),
                })
                route.fulfill(status=status, headers=safe_headers,
                              body=str(result.get("response_excerpt") or ""))
            except Exception as exc:  # broker failure must fail closed
                captured.append({"url": target, "method": method,
                                 "resource_type": route.request.resource_type,
                                 "blocked": True, "block_reason": "broker_request_failed",
                                 "error_type": type(exc).__name__})
                route.abort()

        def on_response(response):
            request = response.request
            if not self.scope.allows(request.url):
                return
            captured.append({
                "url": request.url, "method": request.method,
                "status": response.status, "resource_type": request.resource_type,
                "headers": {name: "" for name in request.headers.keys()},
                "content_type": response.headers.get("content-type"),
                "initiator": None,
            })

        context.route("**/*", guard)
        if self.request_handler is None:
            context.on("response", on_response)
        if not hasattr(context, "route_web_socket"):
            raise RuntimeError("This Playwright version cannot enforce WebSocket blocking")
        context.route_web_socket("**/*", lambda websocket: websocket.close())
        page = context.new_page()
        try:
            try:
                navigation_response = page.goto(url, wait_until="domcontentloaded", timeout=self.timeout_ms)
            except Exception as exc:
                # Preserve broker evidence captured before a later navigation/resource failure.
                refs = tuple(sorted({
                    str(ref) for item in captured for ref in (item.get("evidence_refs") or ()) if ref
                }))
                return PageObservation(
                    url=url, error="navigation_error: " + type(exc).__name__,
                    network=tuple(captured), evidence_refs=refs,
                )
            try:
                final_url = page.url or url
                for selector in self.challenge_selectors:
                    try:
                        if page.locator(selector).count():
                            refs = tuple(sorted({
                                str(ref) for item in captured
                                for ref in (item.get("evidence_refs") or ()) if ref
                            }))
                            return PageObservation(url=final_url, challenge=True,
                                                   network=tuple(captured), evidence_refs=refs)
                    except Exception:
                        continue
                html = page.content()
                hrefs = page.eval_on_selector_all(
                    "a[href]", "els => els.slice(0, 500).map(e => e.getAttribute('href'))") or []
                links = tuple(href for href in hrefs if href)
                refs = tuple(sorted({
                    str(ref) for item in captured
                    for ref in (item.get("evidence_refs") or ()) if ref
                }))
                return PageObservation(url=final_url,
                                       status=(navigation_response.status if navigation_response else None),
                                       html=html, links=links, network=tuple(captured),
                                       evidence_refs=refs)
            except Exception as exc:
                # DOM extraction can fail after broker responses have already been captured.
                # Never discard their evidence just because page inspection failed.
                refs = tuple(sorted({
                    str(ref) for item in captured
                    for ref in (item.get("evidence_refs") or ()) if ref
                }))
                return PageObservation(
                    url=page.url or url, error="page_observation_error: " + type(exc).__name__,
                    network=tuple(captured), evidence_refs=refs,
                )
        finally:
            context.close()


class PlaywrightExecutionDriver(_PlaywrightLifecycle):
    """Observes whether an injected payload's script ran, in a real browser.

    The beacon is bound from the host with ``expose_function`` before navigation, so the only way
    it can be called is for script in the page to run. What the page passed is recorded verbatim;
    comparing it against the probe's marker is :class:`~core.browser.execution.DomExecutionProber`'s
    job, not the driver's -- a driver must not be able to assert a match.
    """

    def __init__(self, origin_scope: OriginScope, *, headless: bool = True,
                 settle_ms: int = 750, session_headers: dict | None = None,
                 playwright_factory=None) -> None:
        super().__init__(headless=headless, playwright_factory=playwright_factory)
        self.scope = origin_scope
        self.settle_ms = min(max(int(settle_ms), 50), 10_000)
        self.session_headers = dict(session_headers or {})

    def observe(self, url: str, *, beacon: str, timeout_ms: int) -> ExecutionObservation:
        self._ensure_browser()
        calls: list = []
        context = self._browser.new_context(accept_downloads=False, service_workers="block",
                                            ignore_https_errors=False)
        if self.session_headers:
            context.set_extra_http_headers(self.session_headers)

        def record(*args):
            # Whatever the page passed, recorded as a string. Never interpreted as a decision.
            calls.append("" if not args else str(args[0])[:256])

        def guard(route):
            if self.scope.allows(route.request.url):
                route.continue_()
            else:
                route.abort()

        try:
            context.expose_function(beacon, record)
            context.route("**/*", guard)
            page = context.new_page()
            try:
                response = page.goto(url, wait_until="load", timeout=timeout_ms)
            except Exception as exc:  # noqa: BLE001 - distinguish a timeout from a real failure
                name = type(exc).__name__
                outcome = TIMED_OUT if "Timeout" in name else FAILED
                return ExecutionObservation(requested_url=url, outcome=outcome,
                                            detail=f"navigation_{outcome}: {name}")
            # An inline handler runs during parse, but give an async one a bounded moment.
            deadline = self.settle_ms
            while not calls and deadline > 0:
                page.wait_for_timeout(50)
                deadline -= 50
            try:
                html = page.content()
            except Exception as exc:  # noqa: BLE001 - a crashed page still has an outcome
                return ExecutionObservation(
                    requested_url=url, outcome=EXECUTED if calls else FAILED,
                    final_url=page.url if calls else "", reported_marker=calls[0] if calls else "",
                    beacon_calls=tuple(calls), detail="content_unavailable: " + type(exc).__name__)
            return ExecutionObservation(
                requested_url=url, outcome=EXECUTED if calls else NOT_EXECUTED,
                final_url=page.url, reported_marker=calls[0] if calls else "",
                beacon_calls=tuple(calls), status=response.status if response is not None else None,
                html=html, content_type=(response.header_value("content-type") or "")
                if response is not None else "",
                detail="beacon called" if calls else "the beacon was never called")
        finally:
            try:
                context.close()
            except Exception:                 # noqa: BLE001 - closing a crashed context may fail
                pass
