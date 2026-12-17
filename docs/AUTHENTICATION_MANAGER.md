# Autonomous Authentication Manager (AAM)

## Scope
AAM provides engagement-scoped identities, encrypted session persistence, adapter contracts, expiry handling and controlled recovery. Agents receive only an opaque `session_id`; session material is retrieved inside the broker through `material_for_broker` and must never be included in an LLM prompt, handoff, finding, or audit event.

## Three implementation layers
1. **Session manager:** Cookie/JWT/API-key/form adapters, encrypted vault, state lifecycle and bounded recovery.
2. **OAuth2/OIDC and identities:** token exchange/refresh adapters and separate identity namespaces per engagement (for example user/admin/test account). Never silently substitute identities.
3. **Browser authentication:** optional isolated Playwright runner. The runner is injected by the operator; this core does not create an unrestricted browser or network path.

## Configuration and key management
- Set `WITHERHOARD_AUTH_VAULT_KEY` to a Fernet key provisioned outside the repository and process arguments. Generate one with `python scripts/auth.py genkey`. The earlier name `HACKBOT_AUTH_VAULT_KEY` is still honoured; when both are set the new name wins.
- Keep credentials in environment variables or an external secret manager. Identity configuration stores environment-variable names only; a literal secret in an identity config is refused.
- The SQLite session payload is encrypted at rest. Back up the vault key under operator control; loss of the key makes sessions unrecoverable.
- Each ciphertext carries its engagement, identity and session ids **inside** the encrypted envelope and they are re-checked on decrypt, so a row copied or edited at the database level cannot be replayed under another engagement or identity (Fernet has no associated-data input of its own, so this is done in the envelope).
- Do not commit local DBs, vault keys, cookies, tokens, or credentials.

### Key rotation
The variable may hold several comma-separated keys: the **first** encrypts, **every** key can decrypt.

1. Generate a new key (`python scripts/auth.py genkey`) and put it **first**: `WITHERHOARD_AUTH_VAULT_KEY="<new>,<old>"`.
2. Run `python scripts/auth.py --db .local/state.sqlite3 rotate-keys`. It re-encrypts every stored session under the new key in one transaction; if any row cannot be decrypted with the keys supplied, nothing is rewritten and the command fails.
3. Remove `<old>` from the variable. Sessions are now readable only with the new key.

This is operator-managed key handling, not a KMS integration.

## Session state and token lifetime
- `material_for_broker` serves credentials only for a session in a usable state. A session parked in `CHALLENGE_REQUIRED`, `RECOVERY_FAILED` or another non-authenticated state never yields credentials, and a session stuck in `EXPIRING` is recovered rather than trusted.
- OAuth2/OIDC lifetimes follow RFC 6749: `expires_in` (relative seconds) is converted to an absolute expiry when the token is stored; an absolute expiry takes precedence, garbage values are ignored, and a non-positive lifetime is treated as already expired, so the session is refreshed before it is used again.
- Authentication material is vetted before it is sent: header values containing CR, LF or NUL are rejected, an API-key header name cannot be a framing header, and the broker re-checks whatever an adapter returns.
- `purge_expired` deletes sessions that expired more than a grace period ago (data minimisation); `revoke_engagement` revokes every session of an engagement.

## Recovery policy
- A 401 may trigger refresh, then an explicitly configured login flow.
- A 403 is an access-denied response and is never treated as session expiry.
- Only GET/HEAD/OPTIONS may be retried, at most once, after successful recovery.
- POST/PUT/PATCH/DELETE are never automatically replayed. Reconcile possible side effects manually.
- MFA, CAPTCHA, passkeys, consent screens and external approvals pause for a human; no bypass is attempted.
- Identity selection is explicit per task; there is no automatic privilege escalation or identity switching.

## Adapters and transport
Network adapters receive `BrokerAuthTransport`, which is bound to the configured base origin, task scope subset, engagement allowlist, DNS-pinned destination, response-size ceiling, no-redirect policy and engagement rate-limit lease. It permits only GET discovery/JWKS and POST form/token exchanges. Token response bodies remain in memory and are never captured as evidence or written to audit logs. The engagement must explicitly include `authentication-http` in `allowed_test_classes`; the normal active HTTP class remains separately required for target testing.

OIDC requires an operator-supplied expected nonce and an explicit broker-routed `jwks_path`. It validates the compact ID Token signature (RS256 or ES256), `kid`, issuer, audience, authorized party for multiple audiences, nonce, expiration, issued-at and not-before claims. Unsupported algorithms and ambiguous/missing keys fail closed. Discovery metadata's issuer and JWKS origin are checked against the configured issuer.

Browser authentication uses the built-in optional Playwright runner. Before any browser starts it checks that the login origin is in the engagement scope and pins the validated address; it then launches an isolated headless Chromium context, blocks downloads and service workers, allows only same-origin GET/HEAD/OPTIONS plus one POST to the operator-configured `submit_url` (defaulting to `login_url`), blocks all other mutating methods and WebSockets, and returns only origin-scoped session cookies. Errors never carry the credentials and drop the underlying exception chain, which could echo them. MFA/CAPTCHA/passkey challenges are surfaced as `challenge_required`; automation stops and an operator must complete the challenge through an approved manual workflow. It does not bypass challenges or export browser profiles/storage state.

## Operator CLI
Generate a vault key and provision it out-of-band:

```bash
python scripts/auth.py genkey
export WITHERHOARD_AUTH_VAULT_KEY='...'
```

Register an identity using a local JSON config containing environment-variable references only:

```bash
python scripts/auth.py --db .local/state.sqlite3 register --engagement-id ENG-ID --identity-id tester --adapter form --config .local/auth-tester.json
python scripts/auth.py --db .local/state.sqlite3 authenticate --engagement-id ENG-ID --identity-id tester --scope-asset app.example.test
python scripts/auth.py --db .local/state.sqlite3 list --engagement-id ENG-ID --identity-id tester
python scripts/auth.py --db .local/state.sqlite3 revoke --engagement-id ENG-ID --identity-id tester --session-id sess_...
```

The engagement must be active, explicitly approved, and allow `authentication-http` for network-backed form/OAuth exchanges. Its operator-authored `rules_of_engagement.authorized_identity_ids` list is the source of truth for which identities tasks may select; a task cannot authorize itself by populating its own identity list. The config's `base_url` must be an exact in-scope origin. Keep local config files, vault keys and environment values out of Git.

For an approved identity, the opaque session can be used by the normal assessment entrypoint:

```bash
python scripts/run_assessment.py --engagement-id ENG-ID --seed-url https://app.example.test/ \
  --auth-identity-id tester --auth-session-id sess_...
```

Both flags are required together. The identity must already appear in the engagement's
`authorized_identity_ids`. The session ID is only a reference; the broker decrypts material
inside the HTTP execution boundary. The session is available to authenticated discovery and
single-identity adaptive probes. Paired two-identity comparisons deliberately require separate
tasks and will not reuse one session for both actors.

For browser auth, install the optional Playwright dependency and Chromium runtime with `python -m pip install -r requirements.txt -r requirements-browser.txt && python -m playwright install chromium` (`requirements-dev.txt` includes both). The framework and its tests run without Playwright; the browser tests then report an explicit skip.

## Analysis of captured authentication evidence

`core/auth/analysis.py` is the read-only half of this component: deterministic analyzers over
artifacts the broker already stored, used as validation oracles. No network, no credentials, no
forging, no cracking.

| Function | Reads | Names |
|---|---|---|
| `analyze_session_cookies` | the `cookie_security_flags` of a response artifact | `missing_secure`, `missing_httponly`, `missing_samesite`, `samesite_none` |
| `find_jwt` / `analyze_jwt` | a response body | `alg_none`, `symmetric_signature`, `missing_exp`, `excessive_lifetime`, `missing_issuer`, `missing_audience`, `unparseable` |
| `analyze_oauth_authorization_request` | a request URL | `missing_state`, `missing_pkce`, `plain_code_challenge`, `implicit_flow`, `cross_origin_redirect_uri` |
| `analyze_authorization_server_metadata` | a discovery document | `pkce_unsupported`, `pkce_plain_only`, `implicit_flow_supported`, `id_token_alg_none`, `id_token_symmetric_alg`, `missing_jwks_uri`, `issuer_mismatch`, `token_endpoint_auth_none` |

**No secret is recorded.** A session cookie's name and value never reach the vault (the broker
redacts `set-cookie` and keeps only the attribute flags), and `analyze_jwt` returns the
algorithm, which claim *names* are present and the lifetime — never the token, a signature or
any claim value. A `kid` is reported as a presence flag, because a `kid` is an injection
*surface* rather than a weakness and its value could name an internal path.

Each analyzer answers from a **closed vocabulary**, which is what makes it usable as an oracle:
the verdict is a function of the evidence, so two validators reading one artifact agree. A
response that sets no cookie, carries no token or holds an unparseable document is
INCONCLUSIVE with an evidence request — never a clean bill of health.

Deliberately absent, and named as coverage gaps rather than implemented badly: signature
verification or forging, algorithm confusion by re-signing a token, HMAC secret brute force, and
driving an OAuth, OIDC or MFA flow. Nothing in the planner reaches these oracles
([CAPABILITY_AUDIT.md](CAPABILITY_AUDIT.md) §2.2 records all four as
`implemented_disconnected`), so they judge what an operator or an agent hands them.

## Current validation status
Maturity: `lab_verified` for the session store, adapters, OIDC validation and the broker transport against synthetic local fixtures; browser login is `lab_verified` only where Chromium is installed (the CI `test` job installs it) and is otherwise exercised through an injected fake. `tests/test_auth_hardening.py` covers header injection, `expires_in`, parked-session refusal, key rotation (including the operator command), ciphertext binding, cross-engagement and cross-identity isolation, secret non-persistence and the browser login guards. These are synthetic-lab checks; they do not prove compatibility with every identity provider or production browser flow.

The analyzers in `core/auth/analysis.py` and the privilege/tenancy functions in
`core/graph/authz.py` are `implemented_unverified`: `tests/test_auth_authz_expansion.py` (64)
covers every weakness in each vocabulary, that no token or claim value reaches a validation
record, that an observed (non-control-plane) role or tenant yields `None` rather than a
characterisation, and that characterising a path adds no path. They have not been run against a
real identity provider.

The branch also adds cryptographic OIDC claim/signature tests, a local HTTP integration test crossing the broker transport and encrypted session store, and a real local Playwright login test executed in CI with Chromium. OAuth2/OIDC provider-specific authorization-code bootstrap and operator-mediated interactive challenge completion remain provider/operator responsibilities. Authenticated active-task propagation is validated at plan creation and consumed inside the HTTP broker; end-to-end execution against an external target remains intentionally untested.

## Session lifecycle operations

`python scripts/auth.py refresh --engagement-id ... --identity-id ... --session-id ...` forces the normal refresh/reauthentication path and prints metadata only. The CLI gates refresh, listing and local revocation on an active engagement and a pre-authorized identity. `revoke` removes the encrypted local session so Witherhoard can no longer use it; it does not claim to revoke the token at the remote identity provider. Provider-side revocation is not attempted by the current adapters.

Identity configuration is stored as non-secret JSON. Secret-bearing settings must be explicit uppercase environment-variable references (`*_env` or `secret_fields`); literal passwords, tokens, cookies, API keys, nonces and private keys are rejected. OAuth/OIDC token endpoint paths are metadata and are not treated as token values. OIDC expected nonces are resolved from `expected_nonce_env` at runtime.
