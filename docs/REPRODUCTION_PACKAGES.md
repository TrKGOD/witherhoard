# Reproduction & PoC Package Generator

Status: **`lab_verified`** for `generated` → `executed` — covered by
`tests/test_reproduction_packages.py`, exercised end to end by
`tests/test_engagement_end_to_end.py`, and **measured** by one real engagement
(`docs/LAB_ENGAGEMENT.md`): a package built from two vault-verified source artifacts, executed by
re-sending its recorded request through the scope-enforcing broker, still verifying afterwards
(record intact, sources unchanged, usable for retest), and reported as `executed`. The rendered
`curl.sh` was run without `--confirm-authorized` and refused to send, exit code 2.

Not verified, and so still `implemented_unverified`: the **`independently_validated`** state — no
package has reached it, because that needs an independent corroborator the lab does not provide.
No package has been executed against a live target at all; loopback only.

## The one distinction this subsystem exists to keep

```text
generated                  the files exist; nothing has been run.  THIS IS NOT PROOF.
executed                   the package's requests were executed through the broker, and the
                           record names those ledger executions.
independently_validated    a validation record — whose own evidence_verified flag is set, by a
                           validator who is not the finding's proposer — judged the evidence of
                           such an execution.
```

`reproduction_state` starts at `generated` and advances only through `mark_executed(package_id,
execution_ids)` and `mark_independently_validated(package_id, record_id)`, each of which checks
the thing it claims. The reporting engine renders `generated` as **"GENERATED ONLY — not run,
not proof of reproduction"**, and a generated-but-never-executed package appears in the report's
limitations.

## No network path, by construction

`core/reproduction/` imports no HTTP transport: no `socket`, no `http.client`, no `requests`, no
`urllib.request`. `tests/test_reproduction_packages.py` asserts this by parsing the module's
imports, so the property survives a refactor. A generated reproduction can therefore only be
*sent* the way everything else is — through the scope-enforcing broker, with its scope checks,
rate limits, response-size caps and per-request operator approval for anything state-changing.

Generated scripts do not run because they were generated. Every executable file this generator
renders refuses to send anything until it is invoked with `--confirm-authorized`, and prints
what it is about to do first.

## Input: recorded evidence only

`generate(finding_id)` builds from artifacts the engagement already holds:

1. the finding's artifacts are fetched from the catalogue and **re-verified through the vault**;
   if any fails integrity, the generator refuses rather than building on drifted bytes;
2. the vulnerability class comes from a validation record (or an explicit argument), never a
   guess;
3. `requirements_for(class)` says what a reproduction of that class needs and which single
   format suits it;
4. `sufficiency(class, present_types)` compares the contract with the artifact types actually
   present in a **substantiating** state.

If evidence is insufficient, the package is still recorded — with `evidence_sufficient = 0` and
a `missing_evidence` list naming exactly what is absent. **Nothing is invented**: no step is
written for a request nobody made, and `observed_behavior` is read from a recorded response or
left out.

## Output: one format per class, not every format for every finding

| Test shape (`core/pipeline/strategies.py`) | Primary format | Companion |
|---|---|---|
| `single` — one request judged alone | `curl` | raw HTTP request |
| `pair` — same request as two identities, compared | `python` | raw HTTP request |
| `triple` — baseline plus a boolean pair | `python` | raw HTTP request |
| `single_response` — signal arrives out of band | `bash` | raw HTTP request |

The format follows from the shape because the comparison *is* the proof: a paired
authorization test needs a program that performs both calls and diffs them, while a single
reflected-input probe needs nothing more than a curl line. JavaScript and PowerShell are in the
migration's vocabulary and are deliberately never selected — no renderer produces them, and
offering a format that does not exist would be a claimed capability.

Every package also carries a README and a plan document stating preconditions, steps, expected
versus observed behaviour, cleanup, and the evidence gaps that remain.

## Credentials

`sanitize_headers` replaces every sensitive header value with a **named environment
placeholder** (`WITHERHOARD_AUTHORIZATION`, `WITHERHOARD_COOKIE`, …) and the README lists the
variables the operator must set. No real credential, live session token, API key or cookie value
reaches a generated file — and in most cases cannot, because `set-cookie` and other sensitive
headers were redacted before the evidence was captured.

## Provenance and integrity

A package record carries:

* `source_artifact_ids` and `source_evidence_hashes` — exactly which artifacts, at which
  SHA-256, it was derived from;
* `generated_artifact_ids` — the artifacts it produced, catalogued as `generated`;
* `integrity_hash` — SHA-256 over the whole derivation (migration 019 makes the record
  immutable, so a rewrite is refused by the database, not merely detected);
* `version`, `superseded_by` — a finding's packages are versioned, and an old one is kept.

`verify(package_id)` answers two independent questions: is the record itself intact, and does
every source artifact still verify. A regression retest months later needs both; the report
shows `record_intact`, `usable_for_retest` and any `drifted_source_artifacts`.

## Export

`export_package(generator, package_id, destination)` materializes the package's files into a
directory the operator names. That is the only place its bytes are written outside the vault.

## What it does not do

* It does not send anything, and has no code path that could.
* It does not generate a package for a class it has no requirements for; an unknown class is a
  documented refusal.
* It does not turn an LLM explanation into an observed result. Narrative text in a package is
  marked as a plan or an expectation; `observed_behavior` comes from a recorded response.
* It does not mark itself reproduced. Only a ledger execution and an independent validation
  record move the state.
