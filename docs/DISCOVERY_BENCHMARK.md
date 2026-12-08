# Vulnerability-discovery benchmark

Measures what the pipeline actually finds, against a target whose answers are written down. It is
distinct from the synthetic scenario harness in `core/benchmark/runner.py`, which scores oracles on
fabricated evidence: here the whole path runs for real — graph → planner → deterministic policy →
tool selection → the scope-enforcing HTTP broker → the evidence vault → the independent oracles →
the finding lifecycle — and every request crosses loopback to a server the benchmark starts itself.

```bash
python scripts/run_discovery_benchmark.py
python scripts/run_discovery_benchmark.py --browser --require-browser  # measures xss for real
python scripts/run_discovery_benchmark.py --json-out .local/after.json
python scripts/run_discovery_benchmark.py --compare .local/baseline-before.json
python scripts/run_discovery_benchmark.py --fail-on-false-positive     # the CI gate
```

`--browser` supplies a real headless Chromium, which is what the `xss` class needs: reflected XSS
is confirmed only by an *observed execution*, so without it that class cannot exceed INCONCLUSIVE
and its recall is 0.000 by construction rather than by measurement. The driver's navigation is
confined to the lab's own loopback host and ephemeral port by the same allowlist the HTTP broker
enforces. `--require-browser` exits non-zero when no browser can be launched, so a run that
quietly measured `xss` without one is never reported as green; the report records which it had.

The command is in `hooks/command_guard.py`'s QA allowlist, so like every QA command it is refused
while an engagement is active, and its two path-taking flags are confined to `.local/*.json`.

## The target, and why it is not Juice Shop

The brief lists Juice Shop, DVWA, crAPI and WebGoat. Each needs a container runtime, which this
project's development environment does not have — and a benchmark whose target cannot be started
is a benchmark that cannot be run. The brief also allows *purpose-built vulnerable applications for
specific vulnerability classes*, and that is what `core/benchmark/vulnerable_lab.py` is:
thirteen routes, four classes, and `GROUND_TRUTH` stating the correct conclusion for each.

Every class has three routes, and the third is the point; one route also has a second parameter,
and that is the point of the thirteenth:

| Route | What it does | Really vulnerable to |
|---|---|---|
| `/go` | redirects to the supplied URL unchecked | `open_redirect` |
| `/safe/go` | accepts only a same-origin path | — |
| `/trap/redirect` | echoes the supplied URL **inside a same-origin `Location`** | — (trap) |
| `/render` | evaluates `a*b` where it is fenced, **and injects unescaped** | `ssti` **and** `xss` |
| `/safe/render` | escapes and never evaluates | — |
| `/trap/render` | prints the probe's expected product as page content | — (trap) |
| `/download` | traversal reaches a passwd-shaped fixture | `path_traversal` |
| `/safe/download` | basename looked up in an allowlist | — |
| `/trap/file` | returns 200 and echoes the refused path | — (trap) |
| `/echo` | reflects unencoded into HTML | `xss` |
| `/safe/echo` | escapes the reflection | — |
| `/trap/echo` | reflects unencoded into JSON | — (trap) |
| `/report` | **two parameters**: `file` is allowlisted, `page` reaches the fixture | `path_traversal` |

The trap rows are what make precision mean something. Each is shaped exactly like a finding and is
not one, so an implementation that confirms it loses measurable precision rather than starting an
argument about interpretation. The lab never reads the host's real files: `/download` serves a
fixture in the module.

**`GROUND_TRUTH` is exhaustive, not per-route.** It declares all 4 × 13 = 52 (class, route) cells,
because a cell left undeclared is a cell where neither a hit nor a false positive can be seen. An
earlier version declared only the three cells each class was built for, and `/render` — which
reflects its parameter unescaped as well as evaluating it — was therefore undeclared for `xss`: a
real, browser-confirmed XSS finding there scored as nothing, and a *false* positive on any of the
other 36 undeclared cells would have been just as invisible, leaving precision measured over a
quarter of the surface. The run now reports `unscored_confirmations`, any SUPPORTED verdict that
still falls outside the table, and `tests/test_discovery_benchmark.py` requires that list to be
empty.

**`/report` exists to measure parameter coverage, not another oracle.** Every other route takes a
single parameter, so a tester that probed one parameter per endpoint scored exactly the same as one
that probed them all -- the benchmark could not see the difference, and for a long time there was
one to see. `/report` takes `file` and `page`; `file` is allowlisted and refutes, `page` reaches
the fixture, and every name-ranked chooser puts `file` first. One probe per endpoint therefore
tests the safe parameter, concludes the route is clean, and misses a real vulnerability.
`tests/test_discovery_benchmark.py` asserts the ranking as well as the finding, so the route cannot
quietly stop proving anything.

**One cell is one question, however many parameters answer it.** Since hypotheses are per-parameter
(migration 015), several can land on one (class, route) cell. They are folded into a single verdict
before scoring -- otherwise one cell would be counted two or three times and precision and recall
would be measured over denominators the answer sheet never declared. The fold is deliberately
fail-closed: a confirmation on any parameter answers the cell, and anything undecided (an
INCONCLUSIVE, or a parameter never attempted) outranks a refutation, because "absent" is a claim
about the whole route and is not established while any parameter is still unanswered.

## Metrics, and what is deliberately *not* averaged

Precision, recall and F1 per class and overall, plus:

- **`inconclusive_rate`**, reported separately. An inconclusive result is neither a hit nor a miss,
  and folding it into either hides it.
- **`refuted_real` vs `inconclusive_on_real`**. Both cost recall, but a confident wrong answer
  about a vulnerable route and an honest "cannot tell" are different engineering failures needing
  different fixes, so they are counted separately.
- **Undefined metrics are `None`**, never `0.0` or `1.0`. A precision of zero and an undefined
  precision are different facts; `format_report` prints `-`.
- **`parameters_probed` / `parameter_count`** per class: the distinct parameter names that
  actually carried a probe. A class can score a perfect recall having tested one parameter per
  endpoint, so this is the number that says how much surface the score was measured over.
- **`not_executed_on_real`**, counted against recall *and* reported separately. A real
  vulnerability the planner never attempted is still a miss; excluding it would let a class that
  was simply not reached report a flattering recall over the few cases it did attempt. The
  separate count says the fix is "make it executable", not "make the oracle better".
- **Route coverage**, so endpoint discovery is never mistaken for endpoint testing. Scoring and
  coverage share one `route_of`; they once had two, and the coverage one matched by *suffix*, so
  testing `/safe/go` alone reported `/go` as covered too — four routes could be counted as
  covered without ever being requested.
- **`unscored_confirmations`**, so a confirmation outside the answer sheet is a visible number
  rather than a silent omission.

## Measured results

Executed with `python scripts/run_discovery_benchmark.py --browser --require-browser` on
Windows 11 / CPython 3.13.17 with a real headless Chromium (Playwright 1.55.0): 77 requests,
~18 s, over all 52 declared ground-truth cells.

```
class             TP  FP  FN  TN  INC    prec  recall      F1
open_redirect      1   0   0   2    0   1.000   1.000   1.000
ssti               1   0   0  12    0   1.000   1.000   1.000
path_traversal     2   0   0   2    0   1.000   1.000   1.000
xss                2   0   0   9    2   1.000   1.000   1.000
OVERALL            6   0   0  25    2   1.000   1.000   1.000

route coverage 13/13 (1.000), inconclusive rate 0.061
6 validated findings of 6, 77 requests, 18.3s
```

All six real defects were confirmed, all 25 declared-absent cells that were reached were refuted,
and **all four trap routes were refuted: zero false positives.** Every validated finding has a
proposer different from its validator. No confirmation fell outside the ground truth.

Parameter coverage for the same run, which is the number to read alongside recall:

| Class | Parameters probed |
|---|---|
| `open_redirect` | `next` |
| `ssti` | `file`, `filename`, `greeting`, `next`, `q` |
| `path_traversal` | `file`, `filename`, `page` |
| `xss` | `file`, `filename`, `greeting`, `next`, `page`, `q` |

`ssti` does not probe `page` because the planner excludes structural parameter names from template
probing (`SSTI_EXCLUDED`); `open_redirect` probes only `next` because no other declared parameter
name carries a redirect signal. Neither is a coverage failure — both are the ranking refusing to
spray every parameter with every class.

### Before → after

The "before" column is the same benchmark restricted to the classes that had an executor before
this work (`--categories xss`). The other three are *undefined* rather than zero: they could not
be attempted at all, and recording a 0.000 for a class with no executor would misreport a missing
capability as a detection failure.

| Class | Precision (before → after) | Recall (before → after) | FP | Notes |
|---|---|---|---|---|
| `open_redirect` | – → **1.000** | – → **1.000** | 0 | new class |
| `ssti` | – → **1.000** | – → **1.000** | 0 | new class |
| `path_traversal` | – → **1.000** | – → **1.000** | 0 | new class |
| `xss` | 1.000 → 1.000 | 1.000 → 1.000 | 0 | unchanged, as expected |
| **Overall** | – → **1.000** | – → **1.000** | **0** | 2 of 6 real defects reachable before, 6 of 6 now |

### Parameter coverage, before → after

A separate axis from the table above, and the one `/report` was added to measure. Hypotheses used
to be one per (class, endpoint), so exactly one parameter per endpoint was ever probed — the
best-ranked name for the classes that rank, the alphabetically first for `xss` and `sqli`, which
have no name signal at all.

| Class | Parameters per endpoint (before → after) | Effect on this lab |
|---|---|---|
| `path_traversal` | 1 → up to 4 | `/report` found: +1 true positive that was previously unreachable |
| `xss` | 1 → up to 4 | 6 distinct parameters probed instead of 1 per endpoint |
| `sqli` | 1 (alphabetically first) → up to 4 | no lab route has SQL, so coverage rose and the score did not |
| `ssti`, `open_redirect` | 1 → up to 4 | unchanged here: no other declared parameter carries their signal |

`MAX_PROBED_PARAMETERS` (4) is what keeps this from turning one endpoint into a spray; it
multiplies requests per endpoint, so raise it deliberately. Which 4 is decided by **sort
order**, never by the order discovery registered the parameters in: hint priority then
alphabetical for the classes that rank (`probe_parameters`), alphabetical for `xss` and
`sqli`, which have no hint list. The cap decides which parameters are tested at all, and
the parameter is part of the hypothesis id, so an unordered subset would make both the
coverage and the ids depend on crawl order -- a re-crawl would mint ids for a different
subset, the planner would stop recognising tests it had already run, and the target would
be probed again for parameters already covered.

### Without a browser

`python scripts/run_discovery_benchmark.py` (no `--browser`) is the same run with no execution
driver:

```
xss                0   0   2   9    4       -   0.000       -
OVERALL            4   0   2  25    4   1.000   0.667   0.800

route coverage 13/13 (1.000), inconclusive rate 0.121
4 validated findings of 4, 77 requests
```

`xss` recall is 0.000 there *by construction, not by failure*. Reflected XSS can only be confirmed
by an observed execution (`docs/EXPLOIT_VALIDATION.md`), and the benchmark is deliberately not
handed a test double in place of a browser — scoring a class with a stand-in would be exactly the
mocked-executor result this benchmark exists to avoid. The report prints
`browser execution: NONE  (xss cannot reach SUPPORTED without it)` so the number cannot be read as
a detection result. `tests/test_discovery_benchmark.py::BrowserDiscoveryBenchmarkTests` runs the
browser path under CI's `test` job, where `WITHERHOARD_REQUIRE_BROWSER=1` makes a missing browser
raise instead of skip.

## Reproducing, and what a regression looks like

```bash
python scripts/run_discovery_benchmark.py --categories xss --json-out .local/baseline-before.json
python scripts/run_discovery_benchmark.py --compare .local/baseline-before.json --json-out .local/after.json
```

`--compare` prints per-class before/after and marks any class whose precision or recall fell, or
whose false positives rose, as `REGRESSED` — per class, so a regression in one class cannot be
hidden by an improvement in another. `--fail-on-false-positive` turns that into a non-zero exit
for CI, failing on three things rather than one: a false positive, an **unscored
confirmation** (a SUPPORTED verdict on a (class, route) the answer sheet does not declare, so it
was measured against nothing and does not appear in the precision number), and a real
vulnerability reported REFUTED.

The gate's one unacceptable outcome is passing without measuring, so `--categories` is closed
to the scored category names and an empty `--categories` is a usage error. `--categories
path-traversal` — a hyphen where the category has an underscore — used to score an empty set,
print a clean table and exit 0. The gate itself is the pure function `gate_failures`, so what
it fails on is pinned by unit tests rather than by a lab run.

## Limitations

**These numbers are evidence about the oracles, not a claim about production effectiveness.** Read
them with every one of the following in mind.

- **The lab is purpose-built, not realistic.** Thirteen hand-written routes cannot show how the
  pipeline behaves against framework routing, client-side rendering, WAFs, rate limiting,
  authentication flows, multi-step state or an application of any size. A precision of 1.000 here
  says the oracles reject the four false positives *this lab contains*; it does not estimate the
  false-positive rate on a real target, and it must not be quoted as one.
- **Juice Shop, DVWA, crAPI and WebGoat were not run.** All four need a container runtime. None
  was available in the environment where this work was done (`docker` is not installed), so those
  tests **could not be executed** and nothing is claimed about them. The brief also permits
  purpose-built vulnerable applications, which is what this lab is; adding a container-gated
  corpus remains open work and is the single largest gap in this benchmark.
- **Four classes are scored.** SQLi and SSRF have working executors (see
  `docs/CAPABILITY_AUDIT.md` §2.2) but no lab route: the lab has no SQL and no outbound fetch, so
  their precision and recall are **unmeasured**, not perfect. The authorization classes are
  measured separately, against the four-scenario fixture in `tests/test_pipeline_metrics.py`.
- **Query parameters only, and at most `MAX_PROBED_PARAMETERS` (4) of them per endpoint per
  class**, ranked by `core.probes.probe_parameters`. A fifth parameter on one endpoint is not
  probed, and neither is any parameter in a POST body, a JSON document, a header or a cookie:
  every probe in this benchmark travels in the query string. That is a real recall limit on any
  application whose input arrives by another route.
- **One technique per class.** One canonical `../` form with no encoding or filter-bypass variant;
  one boolean pair for SQLi; three template syntaxes but no blind oracle. A real target that needs
  a variant will be refuted, and that is a recall limit this lab cannot show because its routes
  accept the canonical form.
- **Blind variants are out of scope and named as such.** Blind SSTI, blind/asynchronous SSRF and
  DOM-only XSS sinks have no oracle here; `ssti` refutes rather than confirms when nothing is
  reflected, and says so in its explanation.
- **The attack surface is registered, not crawled**, so this measures vulnerability discovery and
  not crawler coverage. `active_surface.py` has its own tests for the latter.
- **SSTI is proposed for every non-structural parameter, by design, and that is the one class
  whose request cost grows with the surface.** Open redirect and path traversal are gated on
  parameter *names* (`core.probes.PARAMETER_HINTS`), so they propose only where a name suggests the
  signal. SSTI has no name signal — any parameter rendered back into a page is a candidate sink —
  so it is proposed for every parameter not in `SSTI_EXCLUDED`. In this lab that is 13 hypotheses
  of which 12 are correct refutations: one request each, bounded by requests-per-second and by
  `rules_of_engagement.max_requests_per_engagement` only when an operator has set that optional
  quota. On a large surface it is the dominant request
  cost of the three new classes. Gating it on an *already-observed* reflection would cut that
  sharply and is sound in principle — the oracle already refutes when nothing is reflected — but it
  is a detection-semantics change, not a tidy-up, so it is recorded here rather than made as part
  of this integration.
- **Ground truth is the lab's own switches**, written next to the handler and independent of what
  the detector concludes — but it is still written by the same authors, so an error in the answer
  sheet would be invisible to the run. The exhaustive 52-cell table and the
  `unscored_confirmations` check are what limit that risk; they do not eliminate it.
