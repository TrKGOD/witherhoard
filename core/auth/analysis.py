"""Deterministic analysis of authentication and authorization evidence already captured.

No network, no credentials, no forging, no cracking. Each function reads one artifact the
scope-enforcing broker already stored and names the weaknesses present in it, from a closed
vocabulary. That is what makes them usable as validation oracles: the answer is a function of
the evidence, so two validators reading the same artifact reach the same verdict.

**Nothing here records a secret.** A session cookie's name and value never reach the evidence
vault in the first place (``core/active_executor.py`` redacts ``set-cookie`` and records only the
attribute flags), and :func:`analyze_jwt` returns the token's *structure* -- algorithm, which
claims exist, how long the lifetime is -- and never the token, a signature, or the value of any
claim. A validation record built from these is safe to put in a report.

What this module deliberately cannot do, and does not claim to:

* verify or forge a signature, or test for algorithm confusion by sending a re-signed token;
* brute-force an HMAC secret;
* drive an OAuth or OIDC flow, or complete an MFA workflow.

Those need live, multi-step, credential-bearing interaction and belong to operator-led testing.
They are named as gaps in ``core/coverage/model.py`` rather than implemented badly here.
"""
from __future__ import annotations

import base64
import binascii
import json
from urllib.parse import parse_qs, urlsplit

#: Session-cookie weaknesses, from the attribute flags the broker records.
SESSION_WEAKNESSES = ("missing_secure", "missing_httponly", "missing_samesite", "samesite_none")

#: JWT structural weaknesses. Structure only: no signature is checked and none is forged.
JWT_WEAKNESSES = ("alg_none", "symmetric_signature", "missing_exp", "excessive_lifetime",
                  "missing_issuer", "missing_audience", "unparseable")

#: Weaknesses of an OAuth 2.0 authorization request, from the URL the broker recorded.
OAUTH_REQUEST_WEAKNESSES = ("missing_state", "missing_pkce", "plain_code_challenge",
                            "implicit_flow", "cross_origin_redirect_uri")

#: Weaknesses of an OAuth 2.0 / OpenID Connect discovery document (public metadata).
METADATA_WEAKNESSES = ("pkce_unsupported", "pkce_plain_only", "implicit_flow_supported",
                       "id_token_alg_none", "id_token_symmetric_alg", "missing_jwks_uri",
                       "issuer_mismatch", "token_endpoint_auth_none")

#: A token valid for longer than this is called out. A day is already generous for an access
#: token; the figure is a documented default, not a standard.
MAX_REASONABLE_LIFETIME_SECONDS = 24 * 60 * 60

_SYMMETRIC_ALGS = ("hs256", "hs384", "hs512")


class AuthAnalysisError(ValueError):
    pass


def _flags(entry) -> set:
    return {str(flag).strip().lower() for flag in (entry or ()) if str(flag).strip()}


def analyze_session_cookies(cookie_security_flags) -> dict:
    """Name the session-cookie weaknesses in the flags the broker recorded.

    ``cookie_security_flags`` is the list-of-lists ``core/active_executor.py`` writes into a
    response artifact: one entry per ``Set-Cookie`` header, holding only its attribute flags.
    Cookie names and values are not in the artifact and are not needed here.
    """
    if cookie_security_flags is None:
        raise AuthAnalysisError("No cookie_security_flags in this response artifact")
    cookies = [_flags(entry) for entry in cookie_security_flags]
    weaknesses, per_cookie = set(), []
    for index, flags in enumerate(cookies):
        samesite = next((flag for flag in flags if flag.startswith("samesite=")), None)
        found = set()
        if "secure" not in flags:
            found.add("missing_secure")
        if "httponly" not in flags:
            found.add("missing_httponly")
        if samesite is None:
            found.add("missing_samesite")
        elif samesite == "samesite=none":
            found.add("samesite_none")
        per_cookie.append({"cookie_index": index, "flags": sorted(flags),
                           "weaknesses": sorted(found)})
        weaknesses |= found
    return {"cookies": len(cookies), "per_cookie": per_cookie,
            "weaknesses": sorted(weaknesses),
            "note": "Attribute flags only. Cookie names and values are never captured, so this "
                    "says nothing about which cookie carries the session."}


def _b64url(segment: str) -> dict:
    padded = segment + "=" * (-len(segment) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(padded.encode("ascii")))
    except (binascii.Error, UnicodeEncodeError, ValueError) as exc:
        raise AuthAnalysisError("JWT segment is not base64url-encoded JSON") from exc


def find_jwt(text) -> str | None:
    """The first JWT-shaped token in a string, or None. Three base64url segments, dot-separated."""
    if not isinstance(text, str):
        return None
    for candidate in _tokens(text):
        parts = candidate.split(".")
        if len(parts) != 3 or not all(parts[:2]):
            continue
        try:
            header = _b64url(parts[0])
        except AuthAnalysisError:
            continue
        if isinstance(header, dict) and "alg" in header:
            return candidate
    return None


def _tokens(text: str):
    token, out = [], []
    for character in text:
        if character.isalnum() or character in "-_.":
            token.append(character)
        elif token:
            out.append("".join(token))
            token = []
    if token:
        out.append("".join(token))
    return out


def analyze_jwt(token) -> dict:
    """Name the structural weaknesses of one JWT. Returns no secret and no claim value.

    The signature is neither verified nor forged: this says what the token *says about itself*,
    which is enough to establish ``alg: none``, a symmetric signature, a missing or absent
    expiry, and an unreasonable lifetime -- all of which are properties of the token as issued.
    """
    if not isinstance(token, str) or token.count(".") != 2:
        return {"weaknesses": ["unparseable"], "header": {}, "claims_present": [],
                "lifetime_seconds": None,
                "note": "The value is not a three-segment JWT; nothing can be said about it."}
    head, body, signature = token.split(".")
    try:
        header = _b64url(head)
        claims = _b64url(body)
    except AuthAnalysisError as exc:
        return {"weaknesses": ["unparseable"], "header": {}, "claims_present": [],
                "lifetime_seconds": None, "note": str(exc)}
    if not isinstance(header, dict) or not isinstance(claims, dict):
        return {"weaknesses": ["unparseable"], "header": {}, "claims_present": [],
                "lifetime_seconds": None, "note": "A JWT header and payload must be objects."}

    algorithm = str(header.get("alg", "")).strip().lower()
    weaknesses = set()
    if algorithm in ("none", ""):
        weaknesses.add("alg_none")
    elif algorithm in _SYMMETRIC_ALGS:
        weaknesses.add("symmetric_signature")
    if not signature.strip() and algorithm not in ("none", ""):
        weaknesses.add("alg_none")      # a signed alg with no signature is the same unsafe shape
    lifetime = None
    issued, expires = claims.get("iat"), claims.get("exp")
    if expires is None:
        weaknesses.add("missing_exp")
    elif isinstance(issued, (int, float)) and isinstance(expires, (int, float)):
        lifetime = int(expires) - int(issued)
        if lifetime > MAX_REASONABLE_LIFETIME_SECONDS:
            weaknesses.add("excessive_lifetime")
    if not claims.get("iss"):
        weaknesses.add("missing_issuer")
    if not claims.get("aud"):
        weaknesses.add("missing_audience")
    return {
        # Header fields only, and only the ones that bear on the verdict. `kid` is reported as a
        # presence flag: a kid is an injection *surface*, not a weakness, and its value could name
        # an internal path.
        "header": {"alg": header.get("alg"), "typ": header.get("typ"),
                   "kid_present": "kid" in header},
        "claims_present": sorted(str(key) for key in claims),
        "lifetime_seconds": lifetime,
        "weaknesses": sorted(weaknesses),
        "note": "Structure as issued. The signature was neither verified nor forged, so this is "
                "not evidence that a token can be tampered with and still be accepted.",
    }


def analyze_oauth_authorization_request(url) -> dict:
    """Name the weaknesses of an OAuth 2.0 authorization request, from its URL."""
    if not isinstance(url, str) or not url.strip():
        raise AuthAnalysisError("An authorization request URL is required")
    parsed = urlsplit(url)
    query = {key.lower(): values for key, values in parse_qs(parsed.query).items()}
    response_type = " ".join(query.get("response_type", [])).strip().lower()
    challenge_method = " ".join(query.get("code_challenge_method", [])).strip().lower()
    redirect = " ".join(query.get("redirect_uri", [])).strip()
    weaknesses = set()
    if not query.get("state"):
        weaknesses.add("missing_state")
    if not query.get("code_challenge"):
        weaknesses.add("missing_pkce")
    elif challenge_method in ("", "plain"):
        weaknesses.add("plain_code_challenge")
    if response_type and response_type != "code":
        # token / id_token / any hybrid returns a credential through the browser.
        weaknesses.add("implicit_flow")
    if redirect:
        target = urlsplit(redirect)
        if target.hostname and target.hostname.lower() != (parsed.hostname or "").lower():
            weaknesses.add("cross_origin_redirect_uri")
    return {"parameters_present": sorted(query), "response_type": response_type or None,
            "code_challenge_method": challenge_method or None,
            "redirect_uri_host": urlsplit(redirect).hostname if redirect else None,
            "weaknesses": sorted(weaknesses),
            "note": "Parameter presence only. A missing state parameter is a CSRF surface, not a "
                    "demonstrated account takeover."}


def analyze_authorization_server_metadata(document, *, expected_issuer=None) -> dict:
    """Name the weaknesses of an OAuth 2.0 / OpenID Connect discovery document."""
    if isinstance(document, (bytes, bytearray)):
        document = document.decode("utf-8", "replace")
    if isinstance(document, str):
        try:
            document = json.loads(document)
        except ValueError as exc:
            raise AuthAnalysisError("The metadata document is not JSON") from exc
    if not isinstance(document, dict):
        raise AuthAnalysisError("The metadata document must be a JSON object")

    def listed(key):
        value = document.get(key)
        return [str(item).strip().lower() for item in value] if isinstance(value, list) else []

    challenge_methods = listed("code_challenge_methods_supported")
    response_types = listed("response_types_supported")
    id_token_algs = listed("id_token_signing_alg_values_supported")
    auth_methods = listed("token_endpoint_auth_methods_supported")
    weaknesses = set()
    if not challenge_methods:
        weaknesses.add("pkce_unsupported")
    elif "s256" not in challenge_methods:
        weaknesses.add("pkce_plain_only")
    if any(item != "code" and item for item in response_types):
        weaknesses.add("implicit_flow_supported")
    if "none" in id_token_algs:
        weaknesses.add("id_token_alg_none")
    if any(alg in _SYMMETRIC_ALGS for alg in id_token_algs):
        weaknesses.add("id_token_symmetric_alg")
    if not document.get("jwks_uri"):
        weaknesses.add("missing_jwks_uri")
    if "none" in auth_methods:
        weaknesses.add("token_endpoint_auth_none")
    issuer = document.get("issuer")
    if expected_issuer and str(issuer or "").rstrip("/") != str(expected_issuer).rstrip("/"):
        weaknesses.add("issuer_mismatch")
    return {"issuer": issuer, "code_challenge_methods_supported": challenge_methods,
            "response_types_supported": response_types,
            "id_token_signing_alg_values_supported": id_token_algs,
            "token_endpoint_auth_methods_supported": auth_methods,
            "weaknesses": sorted(weaknesses),
            "note": "Advertised capability only. What a server advertises and what it enforces "
                    "can differ; confirming the difference needs a live flow."}
