# Vulnerability-discovery benchmark

Measures what the pipeline actually finds, against a target whose answers are written down. It is
distinct from the synthetic scenario harness in `core/benchmark/runner.py`, which scores oracles on
fabricated evidence: here the whole path runs for real — graph → planner → deterministic policy →
tool selection → the scope-enforcing HTTP broker → the evidence vault → the independent oracles →
the finding lifecycle — and every request crosses loopback to a server the benchmark starts itself.

```bash
python scripts/run_discovery_benchmark.py
python scripts/run_discovery_benchmark.py --json-out .local/after.json
python scripts/run_discovery_benchmark.py --compare .local/baseline-before.json
python scripts/run_discovery_benchmark.py --fail-on-false-positive     # non-zero on any FP
```

The command is in `hooks/command_guard.py`'s QA allowlist, so like every QA command it is refused
while an engagement is active, and its two path-taking flags are confined to `.local/*.json`.

## The target, and why it is not Juice Shop

The brief lists Juice Shop, DVWA, crAPI and WebGoat. Each needs a container runtime, which this
project's development environment does not have — and a benchmark whose target cannot be started
is a benchmark that cannot be run. The brief also allows *purpose-built vulnerable applications for
specific vulnerability classes*, and that is what `core/benchmark/vulnerable_lab.py` is: twelve
routes, four classes, and `GROUND_TRUTH` stating the correct conclusion for each.

Every class has three routes, and the third is the point:

| Route | What it does | Correct answer |
|---|---|---|
| `/go` | redirects to the supplied URL unchecked | SUPPORTED |
| `/safe/go` | accepts only a same-origin path | REFUTED |
| `/trap/redirect` | echoes the supplied URL **inside a same-origin `Location`** | REFUTED |
| `/render` | evaluates `a*b` where it is fenced | SUPPORTED |
| `/safe/render` | escapes and never evaluates | REFUTED |
| `/trap/render` | prints the probe's expected product as page content | REFUTED |
| `/download` | traversal reaches a passwd-shaped fixture | SUPPORTED |
| `/safe/download` | basename looked up in an allowlist | REFUTED |
| `/trap/file` | returns 200 and echoes the refused path | REFUTED |
| `/echo` | reflects unencoded into HTML | SUPPORTED |
| `/safe/echo` | escapes the reflection | REFUTED |
| `/trap/echo` | reflects unencoded into JSON | REFUTED |

The trap rows are what make precision mean something. Each is shaped exactly like a finding and is
not one, so an implementation that confirms it loses measurable precision rather than starting an
argument about interpretation. The lab never reads the host's real files: `/download` serves a
fixture in the module.

## Metrics, and what is deliberately *not* averaged

Precision, recall and F1 per class and overall, plus:

- **`inconclusive_rate`**, reported separately. An inconclusive result is neither a hit nor a miss,
  and folding it into either hides it.
- **`refuted_real` vs `inconclusive_on_real`**. Both cost recall, but a confident wrong answer
  about a vulnerable route and an honest "cannot tell" are different engineering failures needing
  different fixes, so they are counted separately.
- **Undefined metrics are `None`**, never `0.0` or `1.0`. A precision of zero and an undefined
  precision are different facts; `format_report` prints `-`.
- **Route coverage**, so endpoint discovery is never mistaken for endpoint testing.

## Measured results

Executed with `python scripts/run_discovery_benchmark.py` on Linux/CPython 3.13, 30 requests,
~6 s. The "before" column is the same benchmark restricted to the classes that had an executor
before this work (`--categories xss`); the other three had no executor at all, which is why their
baseline is undefined rather than zero.

| Class | Precision (before → after) | Recall (before → after) | FP | Notes |
|---|---|---|---|---|
| `open_redirect` | – → **1.000** | – → **1.000** | 0 | new class |
| `ssti` | – → **1.000** | – → **1.000** | 0 | new class |
| `path_traversal` | – → **1.000** | – → **1.000** | 0 | new class |
| `xss` | – → – | 0.000 → 0.000 | 0 | unchanged; see below |
| **Overall** | – → **1.000** | 0.000 → **0.750** | **0** | F1 0.857 |

Route coverage 12/12. Three validated findings, each with a proposer different from its validator.
**All three trap routes were refuted**: zero false positives.

`xss` recall is 0.000 in this environment *by design, not by failure*. Reflected XSS can only be
confirmed by an observed execution (`docs/EXPLOIT_VALIDATION.md`), which needs the Playwright
driver; it is absent here and the benchmark is not given a stand-in, because scoring a class with
a test double would be exactly the mocked-executor result this benchmark exists to avoid. With a
browser driver the class reaches a confirmation — `tests/test_pipeline_e2e.py` proves that path —
but no number for it is claimed from a run without one. The two `xss` inconclusive results are the
vulnerable route (markup injection established, execution not observed) and `/trap/echo` (markup
survived but the response is not served as HTML, so no element was injected).

## Reproducing, and what a regression looks like

```bash
python scripts/run_discovery_benchmark.py --categories xss --json-out .local/baseline-before.json
python scripts/run_discovery_benchmark.py --compare .local/baseline-before.json --json-out .local/after.json
```

`--compare` prints per-class before/after and marks any class whose precision or recall fell, or
whose false positives rose, as `REGRESSED` — per class, so a regression in one class cannot be
hidden by an improvement in another. `--fail-on-false-positive` turns a precision regression into
a non-zero exit for CI.

## Limitations

- Four classes are scored. The other classes in `core/pipeline/strategies.py` either have no
  executor (SQLi, SSRF) or no lab route yet.
- One parameter per endpoint per class, chosen by `core.probes.choose_probe_parameter`. A second
  parameter, or one in a POST body, a header or a cookie, is not probed.
- The attack surface is registered rather than crawled, so this measures vulnerability discovery
  and not crawler coverage. `active_surface.py` has its own tests for the latter.
- The lab is a purpose-built application, not a realistic one. It cannot show how the pipeline
  behaves against framework routing, client-side rendering, rate limiting or authentication
  flows, and a 1.000 precision here is evidence about the oracles, not a claim about real targets.
