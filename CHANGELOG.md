# Changelog

## Unreleased
- **Probes can now travel in a request body, not only the query string** (`core/request_shape.py`,
  `core/pipeline/executor.py`, `core/planner/policy.py`). Every automated probe used to go in a GET
  query parameter -- the single largest reach limit in the pipeline (CAPABILITY_AUDIT #9), because a
  POST form field and a JSON document are where most modern API input arrives. The broker transport,
  the request schema's `body` field and the resolver's `_sent` check (`url + " " + body`) already
  carried a body; the pipeline's plan methods only ever built a query string.
  - *One placement helper.* `core/request_shape.place_probe` turns a parameter, a value and an input
    location (`query` / `form_body` / `json_body`) into a concrete request shape -- method, URL,
    body and `Content-Type`. The executor reads the location discovery already records on each
    parameter node (`core/graph/ingest.py` labels a query parameter `query` and a form field
    `form`) and places the probe there; `sqli`, the reflection/probe classes all share it.
  - *A body probe is state-changing, and stays gated.* Form/JSON means POST/PUT/PATCH, which the
    broker refuses without a timestamped operator approval (CLAUDE.md rule 6). The operator approves
    such probes one endpoint+method at a time in `rules_of_engagement.approved_active_probes` -- the
    same shape the broker requires, matched by one shared function so the planner policy gate and
    the executor cannot drift (`core/request_shape.find_active_probe_approval`). No entry, no probe:
    the planner leaves the hypothesis `awaiting_operator_approval_for_state_change` and the executor
    returns `operator_approval_required_for_body_probe`. The query path is byte-for-byte unchanged.
  - *Proven, not declared.* `tests/test_pipeline_e2e.py::NonQueryInputLocationTests` drives the real
    broker: a JSON-body SSTI and a form-body path traversal each reach a **confirmed** finding, a
    safe body endpoint is **REFUTED**, an unapproved endpoint sends nothing, and the scope gate
    refuses an out-of-scope body target exactly as it does a GET. `tests/test_request_shape.py`
    pins the placement helper. **Still open (#9 remainder):** headers, cookies, path, nested JSON
    and multipart, and body-located reflected XSS (the DOM execution prober drives a query GET).
- **Availability now asks the machine that will run the tool** (`core/tools/environments.py`,
  `core/tools/registry.py`, `core/tools/selection.py`, `core/tools/runner.py`).
  `availability_report` called `shutil.which` on the **orchestrator host** for every tool, and
  `select_tools` rejected whatever it could not find there -- while a tool declaring
  `egress_allowlist`, which is all seven of them, executes inside the operator-built worker image,
  whose only path onto the host is a read-only `/evidence` mount. The question and the answer were
  about different machines: build the image correctly without installing the scanners locally and
  every catalogued tool was reported `requires_operator_configuration`, indistinguishable from a
  real misconfiguration; do the reverse and selection succeeded, then execution died in the
  container with a docker error attributed to execution.
  - *Evidence, not another attestation.* `ContainerImageEnvironment` asks the image: `which
    <binary>` in a container on it, `network="none"` (what is on a filesystem is not a network
    question), cached per binary for the runner's lifetime and deliberately **not** persisted, so
    an operator who rebuilds the image is never told yesterday's answer. `HostEnvironment` still
    answers for a `network="none"` tool, which really does run in the orchestrator's process tree.
    `CapabilityRunner` picks between them per tool by the same stricter-of-two network rule the
    isolation gate uses -- one rule, since the same question decides where a tool must be
    contained and therefore where its binary has to be.
  - *Three answers, not two.* `indeterminate` -- no container backend, no image under `--pull
    never`, no `which` inside it -- is reported as its own state in the report and in the
    rejection, because "your image lacks httpx" and "I could not look" ask different things of an
    operator, and a caller should not have to read prose to tell them apart. A rejection also now
    says where it looked. A subprocess backend is refused the role of answering for an image: that
    would be the host's answer wearing an image label, which is the same defect with better
    manners.
  - Verified against the real busybox image in the `container-isolation` job, where one tool's
    binary is in the image and another's is not, as well as through the fake docker everywhere
    else. Reverting `for_tool` to the host, or folding `indeterminate` into `absent`, each makes
    the matching test fail.
- **`CapabilityRunner` leaked a worker on every run** (`core/tools/runner.py`). Found by the test
  written for the probe cache above, which ran one capability three times and watched the third
  fail. `run` provisioned a worker per tool and never tore it down, so after
  `max_active_workers_per_engagement` (2) every further run was refused for good with
  "Per-engagement active worker limit reached". **The tool path worked twice per engagement and
  then stopped**, and no test noticed because none had run a third time.
  - *Why it is one fix and not two.* Tearing a worker down deletes its workdir, and the tool's
    output lived there -- so releasing the slot would have destroyed the evidence. The output is
    now captured into the `EvidenceVault` (hashed, owned by the engagement, outliving the worker)
    and the run reports an `evidence_id` and SHA-256 instead of a path inside a directory about to
    be removed; teardown then runs in a `finally`, on the refusal paths too. A capture that fails
    is reported in the run rather than swallowed, because evidence that quietly did not persist is
    worse than evidence that says it did not.
- **A tool now really runs inside a container, and a test says so**
  (`tests/test_tool_runner_container.py`, `tests/test_tool_runner.py`,
  `.github/workflows/ci.yml`). The gate stack that funnels every catalogued tool into a container
  shipped with its *refusals* tested and its success path tested nowhere: the
  `container-isolation` job, the only place with a real runtime, ran
  `tests.test_container_integration` and `tests.test_worker_hardening`, neither of which knows
  `core/tools/runner.py` exists. So "a catalogued tool ran in a container" was an assertion no
  machine made, in CI or out of it.
  - *The contained target.* A tool has to reach something, and must reach nothing else. The gated
    module provisions a `docker network create --internal` network -- which has no route off the
    host -- and a target container serving one known body on it. The tool container joins that
    network as its `egress_allowlist` network and fetches the body by IP, so there is no DNS and
    no packet can leave; the engagement scope lists that address, which is what `EgressPolicy`
    then admits. One test takes the address the tool just fetched and removes it from scope: still
    real, still one hop away, now refused with nothing started -- the case a mocked test cannot
    make.
  - *And everywhere else.* `ContainerizedRunTests` drives the same path through a fake `docker`,
    as `tests/test_worker_hardening.py` already does for the backend: our argv, our parsing, our
    rows on every host; the kernel's behaviour in the gated job. It asserts the isolation flags
    are present, that `--pull never` holds, that the operator's egress network is the one joined,
    that a plain bridge is never accepted as a substitute, and that the tool sees exactly its own
    argv after the image. Removing `--read-only`, the bridge refusal, or the stricter-of-two
    network rule each makes exactly one of them fail.
- **A fail-open in the isolation gate** (`core/tools/runner.py`). Found while writing the coverage
  above. Two fields can grant a tool the network and they are different objects: `_isolation_gate`
  read `ToolDefinition.network`, while `WorkerManager` hands the backend `ToolSpec.network`. A
  definition declaring `none` over a spec declaring `egress_allowlist` therefore skipped the
  egress attestation *and* the container requirement, then ran on `SubprocessWorkerBackend` --
  which accepts the network argument and ignores it (`network_enforced=False`) -- so a mismatched
  registration bought unbounded host network access with no containment and no attestation. The
  default catalog has no such mismatch, so nothing was exposed in practice; the gate now takes the
  stricter of the two, where a disagreement can only ever over-constrain.
- **The captured artifact is now locatable** (`core/tools/runner.py`). `WorkerManager` writes a
  tool's output to `<worker workdir>/out_<n>_<tool>.log` and returns the bare name, so
  `scripts/run_tool_capability.py` reported `"artifact": "out_0_httpx.log"` with nothing saying
  which of the engagement's worker directories held it: evidence captured and effectively
  unaddressable. The run now reports the resolved path beside the name.
- **Recorded, not fixed:** a tool's availability is measured on the orchestrator host
  (`shutil.which`) while a containerized tool executes out of the operator-built image, whose only
  host path is a read-only `/evidence` mount. Build the image right without installing the
  scanners locally and the tools are reported unavailable; do the reverse and selection succeeds,
  then exec fails. Neither is a safety hole and both misinform: `docs/CAPABILITY_AUDIT.md` #15,
  with the fix it wants (probe the image through the broker, cache per image and binary).
- **The tool catalog has a caller** (`core/tools/runner.py`, `scripts/run_tool_capability.py`,
  `hooks/command_guard.py`). Raised by an external review, which called the registry
  "majoritariamente declarativo". It was right, and more specifically than it put it: `CATALOG`'s
  seven adapters, their seven real parsers, `ProfilePolicy`, `ToolSelector` and the
  `WorkerManager` broker were all implemented and all tested, and **nothing in the product invoked
  any of them** -- the one thing missing between a tested capability and a usable one.
  `CapabilityRunner` is that caller; `scripts/run_tool_capability.py` is the guarded entrypoint
  beside `active_surface.py` and `active_http.py`, with its argv pinned by the same hook.
  - *Why it is a gate stack and not a wrapper.* A catalogued tool is a **subprocess**, and a
    subprocess does its own networking: it never passes through `core/active_executor.py`, so none
    of the scope resolution, DNS pinning or `EgressPolicy` checking that makes the HTTP broker
    safe applies to it. So the runner re-applies them itself, before launching anything: the
    target must be one of the engagement's declared assets by the broker's own `_scope_assets` /
    `_application_match` / `_host_matches` rules, and **every** address it resolves to must pass
    the same `EgressPolicy` -- which is what stops a public-looking name pointing a scanner at a
    metadata service. Running a tool also needs its own test class (`tool-assisted-discovery`):
    approving brokered read-only HTTP is not approving third-party binaries that open their own
    connections, and an operator who did the first has not thereby done the second.
  - *Isolation is required, and an attestation is not isolation.* Checking an argument cannot
    bound where a process goes **next** -- a crawler follows links, a scanner loads templates.
    `docs/ISOLATED_EXECUTION.md` already named the default-deny nftables ruleset a deployment
    prerequisite "whenever a tool is allowed any network access", and
    `WorkerManager(require_isolation=True)` already refused to fall back to an unsandboxed
    subprocess; neither was reachable because nothing called them. A tool declaring
    `network="egress_allowlist"` -- which is all seven -- now needs
    `tool_egress_controls_attested` in the engagement rules, and that is **necessary and never
    sufficient**: with the attestation present and no container runtime on the host, the tool is
    still refused, with the reason, because ticking a box does not conjure a sandbox. On the
    machine this was written on, that means the catalogued tools do not run, and the tests assert
    exactly that rather than papering over it.
  - Tool output remains DETECTED structure or a CANDIDATE lead through `normalize_tool_result`; a
    test asserts a run creates no `findings` row. Confirmation stays the validation engine's job
    on its own evidence (CLAUDE.md rules 7 and 9).
- **A command-substitution gap in the hook's URL arguments** (`hooks/command_guard.py`). Found
  while adding the third entrypoint, and pre-existing: `--target-url` (`active_surface.py`) and
  `--callback-url` (`active_ssrf_probe.py` and siblings) were validated with
  `startswith("https://")` and nothing else, so `https://a$(id)` passed the guard. The hook
  validates the command as a **string** that a shell then runs, so `$(...)`, a backtick, `|`, `;`
  or `&` in a URL argument is command substitution performed before the script is ever handed the
  value -- legal URL characters, arbitrary execution at approval time. There is now one
  `safe_url_argument` rule used by all three entrypoints, rather than three copies that could
  drift; it only ever refuses more than before. A regression test drives every shell construct
  through each validator, so a fourth entrypoint cannot be added without the check.
- **The three remaining findings of that review, each with a test that fails without the fix**
  (`core/probes.py`, `core/planner/candidates.py`, `core/pipeline/executor.py`,
  `core/validation_engine/facts.py`, `scripts/run_discovery_benchmark.py`). None of the three
  could produce a wrong *finding*; each let work be recorded as done that was not done.
  - *Two places deciding which parameter names are legal, and disagreeing.* The planner excluded
    names the evidence pipeline redacts; the executor excluded those **and** names that cannot sit
    in a query string without escaping rules of their own. So the planner could propose a
    hypothesis naming `user name` or `café`, and the executor would refuse it with an evidence
    request saying the parameter is "no longer an observed, non-sensitive parameter" -- true of
    neither the parameter nor the endpoint. The parameter was never probed, while coverage counted
    the endpoint as attempted and the operator was pointed at a surface change that had not
    happened. There is now one rule, `core.probes.probeable_parameter`, applied by the planner, by
    the executor, and inside `probe_parameters` itself -- the last so a future caller cannot rank
    a name it then cannot use. `ssti` is where that matters most: it has no hint table, so every
    non-excluded name it is handed is ranked. The refusal message now states the rule actually
    applied, including that the planner shares it.
  - *Two definitions of which roles an identity holds.* `_plan_bfla` checked the `HAS_ROLE`
    **edge**'s trust; the validator (`GraphFacts.identity_roles`) also requires the identity
    **node** to be control-plane and the destination to really be a role. `core/graph/schema.py`
    constrains the edge and says nothing about the node, so a control-plane `HAS_ROLE` out of an
    `observed` identity is a legal graph state -- and one where the planner built a function-level
    comparison and sent **two live requests to the target**, only for validation to refuse the
    comparison and ask the operator to reproduce evidence that would be refused again. The planner
    now calls `identity_roles`, so the stricter rule applies first: an identity the control plane
    does not describe holds no roles and planning stops at `no_baseline_identity`, which names
    what to declare. Nothing was weakened to make them agree -- the stricter of the two won.
  - *A benchmark gate that could pass having measured nothing.* `--categories` was unvalidated, so
    `--categories path-traversal` (a hyphen where the category has an underscore) scored an empty
    set, printed a clean table and exited **0** under `--fail-on-false-positive`; `--categories`
    with no value did the same. A CI gate wired to that exit code would have reported green over a
    run that tested nothing. The flag is now closed to the scored set, an empty list is a usage
    error, and the gate additionally fails on an unscored confirmation (a SUPPORTED verdict on a
    (class, route) the answer sheet does not declare -- a positive measured against nothing,
    invisible in the precision number) and on a real vulnerability reported REFUTED. The gate is a
    pure function, `gate_failures`, so it is testable without a lab run.
- **Three defects found by the pre-merge review of this branch, each with a test that fails
  without the fix** (`templates/active-http-request.schema.json`, `core/active_executor.py`,
  `core/planner/candidates.py`, `core/validation_engine/oracles.py`).
  - *An identity label narrower than an identity key.* `identity_label` shipped with the
    pattern `^[A-Za-z0-9][A-Za-z0-9._@:-]{0,119}$`, which looks reasonable and rejects names
    real engagements use: the value is an identity key from the engagement's own directory,
    and that is any non-empty string. `alice+test@example.com`, `svc account`, `_internal`,
    `tenant/alice` and any non-ASCII name made the SHA-256-pinned manifest unvalidatable, so
    *every* object- and function-level authorization comparison at that engagement ended as
    INCONCLUSIVE `plan_refused` -- the whole `lab_verified` vertical, silently, for a reason
    the operator had no way to connect to the identity's name. The label is now **bounded
    rather than shaped** (single line, at most 512 characters, control characters refused)
    and recorded **verbatim**: the resolver compares it for equality with the identity a
    comparison is attributed to, so the old `strip()[:200]` could itself have broken a
    comparison (`" alice "` and `"alice"` are two different keys). A manifest whose label
    could not be recorded is refused in `_validate_request`, before anything is sent, rather
    than dropped when the evidence is written.
  - *A nondeterministic parameter subset.* `sqli` and `xss` sliced `[:MAX_PROBED_PARAMETERS]`
    off `_endpoint_parameters`, whose rows come from `graph.edges("ACCEPTS", ...)` -- a query
    that orders by `edge_type` alone, a constant when filtering on one type, so the order is
    whatever SQLite returns. Since migration 015 put the parameter in the hypothesis id, that
    left both the tested subset and the ids depending on the order discovery happened to
    register the parameters in: a re-crawl could mint ids for a different subset, the planner
    would stop recognising tests it had already run, and the target would be probed again for
    parameters already covered. Both classes now sort (and de-duplicate) before the cap, and
    share one list, since they select on the same rule. `probe_parameters` already sorted for
    exactly this reason; it returns nothing for these two, which have no hint list.
  - *A raw response header in a validation record.* `open_redirect` put the `Location` header
    into its comparison, which `ValidationRecordStore.persist` writes verbatim while
    `core/validation_engine/records.py` states a record holds "a comparison summary -- never
    raw bodies, secrets or tokens". A redirect-shaped parameter (`next`, `returnTo`,
    `redirect_uri`) names an authentication endpoint more often than not, so on the common
    REFUTED path -- the application ignores the probe and redirects to its real destination
    -- that header routinely carries an OAuth authorization code, a `state`, or a
    password-reset token, and a query parameter is not redacted. It now records the redirect
    **hostname** and whether a `Location` was present, which is what the verdict turns on
    and what distinguishes "no Location" from "a relative Location"; every sibling oracle
    already held that line.
- **An authorization comparison can no longer be attributed to an identity that did not make it**
  (`core/active_executor.py`, `core/validation_engine/{resolver,facts}.py`,
  `core/pipeline/executor.py`, `core/authorization_execution.py`, `core/security_testing.py`,
  `templates/active-http-request.schema.json`, `core/benchmark/synthetic.py`). The last row of the
  resolver sweep, and the only one that needed the broker rather than the resolver.
  `owner_identity` / `other_identity` and the two role names were caller context, and a vaulted
  *response* recorded nothing about who fetched it. The policy facts already came from the control
  plane, so nothing could be confirmed from nothing -- but two responses that were both the owner's
  own could be labelled as a cross-identity pair and reach SUPPORTED.
  - The broker records, in the vaulted **request** artifact, the identity the SHA-256-pinned
    manifest declared (`identity_label`, a new *declared* property of the closed request schema, so
    the schema stays closed) and a fingerprint of the credential *references* used -- environment
    variable names only, no secret value read. The label never reaches the wire: only `headers` and
    `secret_headers` do, which is also why the two pair-equivalence checks now exempt it.
  - Both authorization specs require that request artifact beside each response, and the resolver
    refuses the comparison unless each side's request and response share one brokered execution,
    the two sides are different executions, each recorded identity equals the one the caller names,
    and the two credential fingerprints differ.
  - Function level additionally asks the control plane which roles each *recorded* identity holds
    (`GraphFacts.identity_roles`, control-plane trust only): the privileged side must hold the
    restricted role and the other side must not, so two role holders cannot be read as a privilege
    boundary. `HAS_ROLE` is an authorization edge the graph already refuses below control-plane
    trust, so this rests on an existing control rather than adding a new trust assumption.
  - Ten adversarial tests in `AuthorizationAttributionTests`, each with a positive control
    alongside; neutering any single check makes exactly one of them fail. Two existing assertions
    were *strengthened* to require all four evidence roles and the execution links, not relaxed.
- **Oracles no longer accept a caller's description of what counts as proof; they derive it from
  the executed probe** (`core/probes.py`, `core/validation_engine/resolver.py`,
  `core/pipeline/executor.py`). The previous pass required every value an oracle compares against
  to be *fenced by the marker*, which was necessary and not sufficient: the SSTI fence wraps the
  literal expression as well as the product, so a caller could nominate the literal form as
  `expected` and confirm template injection from pure reflection — exactly the confound the fence
  exists to catch — and the traversal `target` still only had to be a known target name, not the
  one the executed payload actually asks for. Validation of caller input is replaced by derivation:
  - `probes.ssti_expectations(marker)`, `probes.traversal_target_for_payload(payload)` and
    `probes.open_redirect_probe_host(marker)` are pure functions, and the probe builder and the
    evidence resolver both call them. One definition, two readers, no way for them to disagree.
  - `SPECS` now lists `expected`, `literals`, `product`, `factors`, `target` and `probe_host` as
    `inline` keys, which the resolver **refuses** rather than filters: a caller that supplies one
    gets an error, not a weaker check. `validation_context_keys()` exposes the per-class allowlist
    and `_execute_single` filters the probe detail through it, so the executor cannot smuggle a
    value in either.
  - Every SSTI literal expression must be proved present in the stored request (`_sent`), so a
    REFUTED verdict rests on an expression the probe really sent.
  - Adversarial tests call `ExploitValidationEngine.validate` directly with manipulated inputs:
    a caller cannot describe what counts as evaluated, reflection alone cannot confirm SSTI, a
    Windows `win.ini` body cannot answer a `/etc/passwd` probe, and an SSRF marker absent from the
    executed request is refused. INCONCLUSIVE on a truncated traversal body is preserved.
- **Every probeable parameter of an endpoint is now its own test** (`database/migrations/
  015_hypothesis_parameter.sql`, `core/planner/hypothesis.py`, `core/planner/candidates.py`,
  `core/probes.py`, `core/pipeline/executor.py`, `core/benchmark/*`). A hypothesis was one per
  (class, endpoint), so exactly one parameter per endpoint was ever probed and whichever parameter
  lost the ranking was never tested at all — a recall ceiling with nothing behind it, since the
  parameter that happens to rank first is not the one most likely to be vulnerable.
  - `parameter` is a column on `planner_hypotheses` and part of the hypothesis's content-hashed
    identity, so two parameters of one endpoint are two hypotheses with their own evidence and
    their own disposition rather than one row overwriting the other.
  - `probes.probe_parameters()` ranks and returns every parameter worth probing, capped by
    `MAX_PROBED_PARAMETERS` (4) so a wide endpoint cannot flood the request budget;
    `choose_probe_parameter` remains as the single-parameter case.
  - The executor honours the parameter its hypothesis names. `HypothesisStore._row()` built its
    dict explicitly and did not expose the new column, so both of a route's hypotheses fell back to
    the ranking and **sent the identical request** — duplicate work and a missed bug. Caught by the
    benchmark scoring the new route as a false negative.
  - Benchmark scoring is **per ground-truth cell, not per hypothesis**, and aggregates fail-closed
    (SUPPORTED > INCONCLUSIVE > NOT_EXECUTED > REFUTED): without this, one cell answered by three
    parameters counted three times, and a cell with one parameter refuted and another never
    executed would have scored as a confident true negative.
  - The lab gained `/report`, whose traversal sink is in the parameter a name-ranked chooser puts
    **second**. It is a measured +1 true positive that was unreachable before: 6 of 6 real defects
    found, 0 false positives, over 52 declared cells. The report now prints `parameters_probed`
    per class, because a class can score a perfect recall having tested one parameter per endpoint.
- **The SSRF marker is now tied to the executed request** (`core/validation_engine/resolver.py`,
  `core/pipeline/executor.py`). A sweep of what every oracle trusts that its evidence does not
  establish left one row outstanding: `_build_ssrf` was the only builder that did not call
  `_sent()`. `callback_matched` is recomputed from the vaulted log's own bytes, so the log itself
  could not be faked -- but the marker it is matched against was caller context and was never
  compared with the request, so a callback genuinely earned by one probe could be presented as
  evidence for a different hypothesis whose own request never carried that marker. `SPECS["ssrf"]`
  now requires the `request` role, which the executor already vaulted and already refused to
  validate without, and the builder checks the marker really was sent. Three tests cover it: the
  misattribution is refused, a real probe still confirms, and dropping the request role fails
  resolution rather than skipping the check.
- **Two false-positive paths closed in the validation contract** (`core/validation_engine/
  resolver.py`, `core/validation_engine/oracles.py`). Found in the independent review pass, by
  asking what each oracle trusts that evidence does not establish. `EvidenceResolver` is documented
  as the boundary where "a caller cannot describe a probe it did not execute", and that held for
  the marker and the payload — which are compared against the stored request — but not for the two
  values the new oracles compare *against*:
  - `open_redirect` took `probe_host` from the caller and compared the response's `Location`
    hostname to it. A request declaring the **application's own host** as its probe host confirmed
    a benign same-origin redirect as an open redirect, because the equality check is reached before
    the same-origin refutation. The host must now carry the probe's marker, must itself appear in
    the executed request, and must not be the application's own host.
  - `ssti` took `expected` from the caller and searched the body for each value. `{"jinja":
    "Welcome"}` confirmed template injection from any page containing the word "Welcome" — the
    fence exists precisely to prevent that and was never enforced. Every expected *and* literal
    form must now be fenced by the marker; the literal forms decide a REFUTED verdict, so they are
    held to the same rule.

  Neither was reachable through the pipeline, whose only caller builds both from `core.probes`, but
  `ExploitValidationEngine.validate` is the API this layer exists to make safe. The marker is the
  one value confirmed to have been in the executed request, so everything the oracles trust is now
  tied to it — enforced at the resolver *and* at the oracle, so a direct call is equally safe.
  `path_traversal` was already sound: its signatures come from `core.probes`, never the caller, and
  its payload was already checked against the request. 19 new tests, 12 of them driving the whole
  chain from vaulted evidence (`tests/test_validation_evidence_chain.py`), including each of the
  lab's three traps resolved from stored artifacts rather than handed to the oracle.

- **The benchmark's measurement, corrected; `xss` measured with a real browser; the capability
  audit reconciled with the code** (`core/benchmark/discovery.py`,
  `core/benchmark/vulnerable_lab.py`, `scripts/run_discovery_benchmark.py`,
  `docs/CAPABILITY_AUDIT.md`). Found by reading the benchmark and the audit against the code and
  the run's own output rather than against their summaries. Every defect flattered the result.
  - *Route coverage was overstated.* Scoring and coverage derived a route from a hypothesis's
    `target_label` two different ways and the coverage one matched by **suffix**:
    `"/safe/go".endswith("/go")` is true, and `/go`, `/render`, `/download` and `/echo` are each a
    suffix of another registered route, so up to four of twelve routes could be reported as covered
    without ever being requested. One `route_of` now serves both.
  - *The answer sheet covered a quarter of the surface.* `GROUND_TRUTH` declared three cells per
    class, leaving 36 of 48 `(class, route)` cells undeclared. `/render` injects its parameter
    unescaped as well as evaluating it, so it is really vulnerable to **both** SSTI and XSS, and a
    browser-confirmed XSS finding there scored as nothing; a *false* positive on any undeclared
    cell would have been equally invisible. The table is exhaustive now, built from a per-route
    declaration of what is really present, and the run reports `unscored_confirmations` — any
    confirmation still outside it — which a test requires to be empty.
  - *A real vulnerability never attempted did not count against recall.* `not_executed` was
    reported but excluded from false negatives, so a class the planner never reached would show a
    flattering recall over the few cases it did attempt. It is a miss now, still reported
    separately as `not_executed_on_real`.
  - *Overall F1 used truthiness*, so a measured precision of `0.000` was printed as undefined
    (`-`) rather than as the fact it is. The per-class metric already used `is not None`.
  - **`--browser` / `--require-browser`.** The benchmark function always accepted an
    `execution_driver` and nothing ever passed one, so `xss` could not exceed INCONCLUSIVE and its
    recall of 0.000 was a property of the configuration, not of the detector. A real headless
    Chromium is now supplied, confined to the lab's own loopback host and ephemeral port by the
    same allowlist the HTTP broker enforces, and `--require-browser` exits non-zero when none can
    launch so a run that quietly skipped it is never reported green. Measured with it: precision
    1.000, recall 1.000, F1 1.000, 5 of 5 real defects confirmed, 23 correct refutations, **zero
    false positives on all four traps**, route coverage 12/12. `docs/DISCOVERY_BENCHMARK.md` states
    what the number does and does not establish; the container-based corpora (Juice Shop, DVWA,
    crAPI, WebGoat) still could not be run, and that is recorded rather than worked around.
  - *Two oracles were more confident than their evidence.* Open redirect confirmed when the probe's
    marker appeared *anywhere* in the redirect hostname, which would also confirm
    `Location: https://wh….invalid.cdn.example.com/` — a name the application built around the
    input that resolves under its own domain; it now requires hostname **equality** with the probe's
    host and reports partial influence as INCONCLUSIVE. Path traversal refuted on an echoed path
    even when the response body had been truncated at the broker's size limit, where disclosure
    further down was not ruled out; truncation is now checked first and fails closed.
  - *The capability audit contradicted the code in four places.* SQL injection was recorded
    `implemented_disconnected` with "**none** (`strategies.py` `automated=False`)" as its executor
    and SSRF `partial` with "**no oracle**", both months out of date; a row listed SSTI and open
    redirect as `missing` three rows below the ones declaring them `lab_verified`; and security
    misconfiguration was `operational` when nothing reaches its oracle at all — there is no planner
    family and no strategy for it, and `active_surface.py` records a missing header as
    `status="configuration_observation"`, explicitly not a finding. Every row now matches the
    registries, DOM XSS is listed as the `partial` capability it is, and
    `tests/test_capability_audit_doc.py` fails the build on each of those claims returning.
  - *One integration regression, in the measurement rather than the pipeline.*
    `tests/test_pipeline_metrics.py` counted a hypothesis the deterministic policy **refused** as
    `hypotheses_without_automated_executor`, reporting a correct authorization decision as a
    missing capability once the planner began proposing `ssti` against a fixture whose rules of
    engagement do not list `web-ssti`. The two are separated now, and the refusal and its reason
    are asserted so the gate's behaviour is pinned.

- **Three new vulnerability classes with complete execution paths, and a benchmark that measures
  them** (`docs/DISCOVERY_BENCHMARK.md`). Each is one brokered read-only probe judged by a
  deterministic oracle, and each oracle is built around the specific false positive its class
  attracts rather than around its happy path:
  - **Open redirect** — the probe names a reserved `.invalid` host and the request does not follow
    redirects. Confirmed only when the response's `Location` **hostname** becomes that host. The
    rejected false positive is the common one: the supplied URL echoed *inside* a same-origin
    `Location`, where the payload is in the header, the status is a redirect, and the browser never
    leaves the origin. A substring check confirms it; parsing the header does not.
  - **Server-side template injection** — the probe asks the server to multiply two caller-chosen
    primes, one expression per engine family, each fenced by its own marker. Confirmed only when
    the product replaces the expression *between its fences*; the product appearing elsewhere in
    the page is not a confirmation, and an echoed expression is an explicit refutation. Reflected
    sinks only: blind SSTI is named as uncovered rather than silently missed.
  - **Path traversal** — confirmed only by the target file's **content signature**, never by a
    status code or by the path being echoed back, so an application that reports the path it
    refused is refuted. The record keeps the signature's name, never the file's content.
  - Added `core/probes.py` (payloads plus the shared, deterministic parameter chooser both the
    planner and the executor use, so the request probes the parameter the hypothesis was proposed
    about without persisting a new column), three oracles, three resolver specs that refuse inline
    response data and re-check that the probe really was in the executed request, three registry
    tools, and discovery signals in `core/planner/candidates.py` keyed on parameter names.
  - `core/pipeline/executor.py`'s single-request path is now generic: `_plan_xss` became
    `_plan_parameter_probe`, shared by every `single` strategy, so adding a class is a declaration
    in `strategies.py` plus a probe and an oracle rather than a new executor. The existing
    read-only, concrete-path and no-credential-parameter guards apply to all of them.
- **A vulnerability-discovery benchmark that actually executes** (`core/benchmark/discovery.py`,
  `core/benchmark/vulnerable_lab.py`, `scripts/run_discovery_benchmark.py`). The full pipeline runs
  against a purpose-built vulnerable application over loopback — Juice Shop, DVWA, crAPI and
  WebGoat all need a container runtime this environment does not have — with `GROUND_TRUTH`
  declaring the correct conclusion for each of twelve routes. Four of those are traps shaped
  exactly like a finding, which is what makes the precision number mean anything.
  - Measured: **precision 1.000, recall 1.000, zero false positives** for each of the three new
    classes; overall precision 1.000, recall 0.750, F1 0.857, route coverage 12/12, three validated
    findings, 30 requests, ~6 s. All four trap routes were refuted.
  - `xss` recall stays 0.000 here *by design*: confirming reflected XSS needs an observed
    execution, the Playwright driver is absent in this environment, and the benchmark is
    deliberately not given a test double to score with.
  - Reports the inconclusive rate separately, distinguishes a real vulnerability *refuted* from one
    left *undecided*, and prints `-` for an undefined metric instead of a flattering `0.0`/`1.0`.
    `--compare` marks per-class regressions; `--fail-on-false-positive` gates CI.
- **SQL injection and SSRF: automated executors, each deliberately narrower than "test this
  endpoint"** (`core/pipeline/executor.py`, `core/validation_engine/oracles.py`,
  `core/validation_engine/resolver.py`, `core/security_testing.py`). Closes the remaining gap the
  reflection work below left open: sqli and ssrf hypotheses were generated and recorded
  `INCONCLUSIVE` with a request for specialist testing, but nothing in the pipeline sent a
  probe for either.
  - **sqli** sends one well-known, non-destructive technique — a quote-delimited boolean pair —
    against the endpoint's first query (or GET-form) parameter, judged by the pre-existing
    differential oracle (`protocol_testing.analyze_sqli_pair`, unchanged). Only GET/HEAD; no
    numeric-context, UNION, stacked, time-based or error-extraction technique; no form POST body,
    JSON body, header or second parameter.
  - *A reflection-confound check guards the oracle.* An endpoint that simply echoes the payload
    back (raw or HTML-escaped) fingerprints its true/false samples differently for reasons having
    nothing to do with SQL, and the differential oracle alone cannot tell the two apart. Before
    trusting it, the executor checks whether the raw or escaped payload appears verbatim in the
    true_case/false_case bodies and declines to call the oracle at all when it does, reaching
    `INCONCLUSIVE` with `reason="reflection_confound"` instead.
  - **ssrf** orchestrates an operator-run, scope-validated callback already configured as
    `rules_of_engagement.ssrf_callback_url` — this framework never stands up or hosts a listener
    itself. Only targets a parameter whose name matches a URL-fetch hint (the same hints the
    planner uses to propose the hypothesis). The marker embedded in the probe is derived
    deterministically from the hypothesis id, not randomised per attempt: an out-of-band callback
    is inherently asynchronous and may be logged well after the probe's own request/response has
    completed, so a fresh marker each attempt would make a later-arriving callback unmatchable
    against any future recheck of the same hypothesis.
  - *The new `ssrf` oracle has no REFUTED outcome at all.* One check that observed neither a
    callback nor a reflection does not rule out blind or asynchronous SSRF, so it can only ever be
    SUPPORTED (a vaulted, marker-matched callback-log artifact) or INCONCLUSIVE. The resolver gained
    a genuine optional-evidence-role mechanism (`EvidenceResolver`'s `optional` spec key) so the
    `callback_log` role can be omitted entirely when no callback log was ever configured, rather
    than forcing an empty placeholder artifact just to satisfy the schema.
  - `core/security_testing.load_marker_matched_callback_events` / `redact_callback_events` are new,
    shared helpers behind both the pipeline executor and the pre-existing, now-refactored
    `scripts/active_ssrf_probe.py` (which duplicated this path-confinement and redaction logic
    inline before); `core/pipeline/tools.py` gained matching `BROKER_SQLI_PROBE` /
    `BROKER_SSRF_PROBE` tool definitions.
  - *Fixed a latent planner-loop bug this surfaced.* Two automated hypotheses that happen to share
    a target node (sqli and xss both target the same parameter) each write an `OBSERVED_ACCESS`
    graph edge on a successful probe. The loop recorded each hypothesis's retry-eligibility
    fingerprint immediately after its own attempt, so a sibling's *later* attempt in the same cycle
    made the first one look like new information had arrived, and it was pointlessly retried next
    cycle — wasting a real request against the target for no reason. Fingerprints are now recorded
    for the whole cycle's attempted batch only once that batch has finished
    (`tests/test_planner_robustness.py::JustifiedRetryTests::test_a_siblings_own_attempt_does_not_make_this_one_look_retestable`,
    written to fail without the fix).
  - Covered end to end: `tests/test_pipeline_e2e.py` (`SqliProbeTests`, `SsrfProbeTests`,
    `SsrfWithoutConfiguredCallbackTests`) against a local synthetic fixture with a real (naive,
    concatenated-query-shaped) boolean differential and a real marker-matched callback log; the
    oracle and resolver layers directly in `tests/test_exploit_validation.py` and
    `tests/test_validation_evidence_chain.py`; the shared callback-log helpers, including path
    confinement and the junction/symlink guard, in `tests/test_security_testing.py`.
  - This was built to the narrowest of three explicitly authorized options for sqli, xss and ssrf
    automation; the xss option chosen (and already shipped, see the DOM execution entry below) was
    superseded by an independently-developed, more rigorous browser-execution design reviewed and
    merged separately.
- **DOM execution producer: reflected XSS can now be confirmed** (`core/browser/execution.py`,
  `PlaywrightExecutionDriver`). This closes the gap the previous entry left open: the oracle could
  accept an execution observation but nothing produced one.
  - A **beacon** — a uniquely named function bound from the host into the page with
    `expose_function` — is installed before navigation, and the probe payload's only effect is to
    call it with the probe's marker (`"><svg onload="<beacon>('<marker>')">`; `svg`/`onload` fires
    on parse, so detection does not depend on a network request succeeding or failing). Only
    running script can call a host binding, which is what makes this execution rather than
    reflection. The payload does nothing else: no navigation, no storage, no outbound request, no
    state change, and a test enumerates what it must not contain.
  - **The marker the page actually passed is recorded, never the one requested**, so a page that
    calls the beacon with something else cannot confirm this probe.
  - **Evidence association is enforced, and fails closed.** The browser's request, response and
    execution record are three artifacts describing one navigation; the resolver now *raises* if
    the execution record names a different `request_url` or carries a different marker than the
    request, rather than returning a weak result. One probe's execution can never confirm
    another's.
  - **Escalation is evidence-led.** `core/pipeline/executor.py` sends an executing payload only
    once the parser has established that markup survived; on a sink that escapes output the driver
    is never reached. Timeouts, browser crashes, and navigation that leaves scope all leave the
    established-injection INCONCLUSIVE in place — a browser that cannot settle the question must
    neither confirm nor refute.
  - Scope is checked before a browser starts and again on the post-navigation URL, and the
    `_PlaywrightLifecycle` base consolidates browser start/stop rather than duplicating it.
  - *Fixed a bug in the executor added earlier in this changelog entry's predecessor:*
    `_execute_single` handed stage one's inert-probe request to `_confirm`, so the independent
    validator re-judged the wrong evidence and a confirmed execution never became a validated
    finding.
  - Verified against a **real Chromium** and a local lab application with a vulnerable sink, an
    escaped sink, a quoted-attribute sink, a JavaScript-string sink and a JSON response
    (`tests/test_dom_execution.py::LabExecutionTests`). Those eight tests skip where Playwright is
    absent and run — unskippably — in CI, which sets `WITHERHOARD_REQUIRE_BROWSER=1`.
- **Hardened the git allowance added in `1c0a9aa`** after an adversarial re-read of it:
  - plain `git checkout <name>` is removed. With no branch of that name git falls back to
    restoring a *path*, so `git checkout core/store.py` would silently discard uncommitted work,
    and the hook cannot tell a branch from a path without resolving refs. Only `checkout -b`
    remains.
  - `safe_local_text` now makes the same `_is_link_like` check as every other `.local` consumer in
    the hook. A commit-message file's *contents* become a pushed commit message, so a symlink
    there would have copied whatever it pointed at into the repository.
  - `--exec-path` (relocates git's subcommands) and `-n` (short `--no-verify`) are named in the
    forbidden-flag list; the exact command shapes already blocked both structurally.
  - Negative tests now enumerate 35 prohibited operations.
- **Reflected-input soundness, and a reflection executor** (full inventory in
  `docs/CAPABILITY_AUDIT.md`).
  - *Fixed a false-positive oracle.* `oracles.reflected_input` treated a marker reflected in an
    "executable context" (`html_body`, `html_attribute`, `script`) as **SUPPORTED**. A probe marker is
    alphanumeric, so it returns byte-identical whether or not the payload around it was escaped:
    `<p>MARKER</p>` was a confirmed XSS, as almost any application that echoes a search term would have
    produced, and a test asserted it. The oracle now separates *echoed*, *injected* and *executed*, and
    only the last confirms — see `docs/EXPLOIT_VALIDATION.md`. New `core/html_context.py` performs the
    analysis, with the three `html.parser` behaviours it depends on pinned against the real parser
    (`tests/test_html_context.py`), including the trap that attribute values are entity-decoded whatever
    `convert_charrefs` says.
  - *Markup injection is now established, not guessed.* An element or attribute **name** carrying the
    marker is a deterministic proof that the probe's markup survived, because neither is ever
    entity-decoded. It is reported as a prioritised lead and still not a finding: a CSP, a sandbox
    attribute or the sink's own escaping can all stop injected markup from running. The signal is gated on
    the response being served as HTML — a JSON body that echoes the probe injects no element.
  - *The `xss` family is executed rather than only planned.* `core/pipeline/executor.py` gained a
    single-request strategy shape and sends one **inert** probe (an unknown element, which a browser
    builds as an `HTMLUnknownElement` that runs no script, fires no handler and issues no request). Its
    ceiling is `INCONCLUSIVE` and a test pins that ceiling. Guards in the executor itself, independent of
    planner policy: read-only methods only, no templated paths, and no credential parameters — `_safe_url`
    redacts a sensitive parameter's value before storage, so probing one would destroy the evidence the
    oracle needs. Confirming reflected XSS additionally needs a `dom_execution` artifact; the oracle and
    the vault-resolved evidence role exist and are tested, and nothing in this release produces one.
  - *Fixed a bypassed approval gate.* `core/planner/candidates.py` computed `state_changing` from the
    endpoint's method, honoured it for the `ssrf` and `idor_bola` families, and hardcoded `False` for
    `sqli` and `xss` — so an injection or reflection probe against a POST/PUT/PATCH/DELETE endpoint
    reached `READY` without the operator approval `PolicyValidator` exists to require.
  - *Fixed a benchmark that scored the unsound rule against itself.* `core/benchmark/runner.py` built the
    positive reflected-input case as the plain echo above, so the XSS arm's precision/recall was
    meaningless.
  - *Fixed a context-losing parse.* `core/html_context.py` unwound its element stack
    unconditionally, so one end tag matching nothing open cleared the whole stack and misreported the
    sink for everything after it (`<textarea></span>MARKER</textarea>` read as HTML body text).
  - *Fixed a defeated test seam.* `core/auth/playwright_runner.py` imported the optional
    `playwright.sync_api` before checking for the injected driver that replaces it, so six browser-guard
    tests errored instead of running without the optional package — the scope-guard, IP-pinning,
    request-blocking and credential-scrubbing tests were silently not running outside CI.
  - *Repository QA and publishing are runnable locally again.* `hooks/command_guard.py` denied every
    command without `config/engagement.local.json`, so with no engagement configured neither the
    documented local checks nor `git` could run at all. It now recognises exactly the commands in README
    "Local checks", plus a fixed git set for publishing a development branch, and permits either only
    while no engagement is active — refusing when that cannot be established. History rewriting, hook
    bypassing, remote retargeting and anything reaching outside the repository stay denied
    unconditionally. The active-execution path is unchanged.
- CI supply chain: every third-party GitHub Action is pinned to a full commit SHA (the release is kept in a
  trailing comment), the container test image to a digest, and the tools CI installs by name (`pip-audit`,
  and `@anthropic-ai/claude-code` in the gated agent-benchmark job) to exact versions, so a change in what CI
  executes is always a change in this repository. `tests/test_ci_pins.py` fails on any floating reference
  (including a `pip install` or `npm install` of an unpinned package, even one split across continuation
  lines) and has its own tests for the checker. An exact version fixes the tool, not its dependencies:
  nothing is hash-locked.
- Raised `cryptography` to `>=50.0.0,<51.0.0` (was `>=44.0.0,<47.0.0`) to clear four published advisories
  (PYSEC-2026-3552/3553/3554, GHSA-537c-gmf6-5ccf) that the advisory dependency audit reported against
  46.0.7; no code changes were needed and the full suite passes on Linux and Windows with 50.0.2.
- **Architecture revalidation, hardening and end-to-end integration** (branch
  `feature/architecture-revalidation`; full register in `docs/REVALIDATION_STATUS.md`). Nothing here is
  `production_ready`; each item states how it was verified.
  - *Pipeline*: `core/pipeline/` connects discovery, graph facts, hypotheses, deterministic policy, tool
    selection, the scope-enforcing broker, the evidence vault, independent validation, graph/coverage and
    the next cycle, proven end to end against a local synthetic access-control fixture
    (`tests/test_pipeline_e2e.py`, measured in `tests/test_pipeline_metrics.py`). At the time of this
    entry only object-level and function-level authorization had automated executors; SQLi/XSS/SSRF
    hypotheses were recorded as `INCONCLUSIVE` with a structured request for specialist testing and
    counted as not executed. (Reflection gained an executor later — see the reflected-input entry above.)
  - *Persistence*: execution ledger (migration `014`) with compare-and-swap transitions, leases, an
    append-only event log, evidence↔execution links and crash reconciliation that never re-sends a request;
    migrations gained checksums, gap/duplicate detection and staged upgrade (`scripts/migrate.py`).
  - *Network and secrets*: `core/netpolicy.py` (canonical-notation, metadata and IPv6-wrapper handling, DNS
    pinning), redirect rules for state-changing methods, multipart CRLF fix, `core/redaction.py` (one
    implementation, key-aware, applied to audit events), `core/pathsafe.py` (link- and junction-aware),
    `core/runtime.py` (cross-platform executable lookup and child encoding).
  - *Authentication*: header-injection guards that compared against the wrong characters, `expires_in`
    handling, no credentials from parked sessions, vault key rotation (`rotate-keys`) and ciphertext
    binding, browser-login scope/DNS/WebSocket guards. New variable `WITHERHOARD_AUTH_VAULT_KEY`
    (`HACKBOT_AUTH_VAULT_KEY` still honoured).
  - *Workers*: container backend fails closed (preflight, no fallback), kills and removes containers on
    timeout/cancel, digest pinning, no implicit pull, mount-option injection refused; subprocess backend
    terminates whole process trees, kills output floods and supports cancellation; the `docker` client is
    no longer held to the tool's memory/process limits (it crashed under them); option injection into
    tool parameters refused; atomic slot accounting; on POSIX the process limit is now relative to the
    user's current task count (an absolute `RLIMIT_NPROC` broke any forking or multi-threaded tool on a
    busy host). The container *isolation* tests exist
    (`tests/test_container_integration.py`) pass in CI against a real Docker 28 runtime (cgroup v2); they
    cannot run on the development machine, which has no container runtime.
  - *Validation and planning*: oracles run only on evidence the engine resolved from the vault and
    re-hashed; inconclusive results carry evidence requests; findings move only on verified records;
    executor failures no longer strand hypotheses; retries only when structural facts changed; coverage
    counts only executed tests; weaker-trust graph upserts cannot overwrite stronger facts.
  - *Knowledge and memory*: ingestion bounds (size, JSON depth/values, embeddings), fail-closed markup
    parsing and atomic rollback; semantic retrieval wraps untrusted text like the full-text path;
    research-feed discovery refuses DTDs and its error path no longer crashes; experience promotion needs a
    verified validation record and proposals are leads, never evidence.
  - *Reports, skills, agents*: confirmed-only reports with explicit validation basis, unresolved
    hypotheses and limitations, markup-injection-safe rendering; Skills are version- and
    content-hash-pinned; `config/agent-contracts.json` is validated against agent files, the dispatch
    allow-list, the handoff schema and the skill registry (`docs/AGENT_CONTRACTS.md` is generated).
  - *CI and dependencies*: Windows and multi-version compatibility jobs, an agent-contract check, a
    gated `container-isolation` job that fails instead of skipping, an advisory `pip-audit` job;
    `requirements.txt` / `requirements-browser.txt` / `requirements-dev.txt` split.
  - *Real-browser tests*: a shared probe launches Chromium and skips where none is installed, or fails
    when `WITHERHOARD_REQUIRE_BROWSER=1` (set by the CI `test` job, which installs Chromium).
  - *Command guard*: `hooks/command_guard.py` now recognises Windows junctions (it used `is_symlink()`,
    which is `False` for a junction, so a junction at `.local`/`config` passed every guard); the helper is
    self-contained on purpose and pinned to `core.pathsafe` by tests.
  - *Fixed along the way*: 17 environment-dependent test failures on Windows (classified in the register,
    none skipped); 19 leaked sqlite connections in tests; `shutil.rmtree(onerror=)` deprecation; the README roadmap heading with literal `\n` sequences; the README evaluator command
    that failed without `--allow-missing`.
  - *Not done*: SSRF/XSS/SQLi automation, container and firewall verification on a real host, tool version
    probing, KMS integration. See the limitations section of the register.
- Added intelligence-layer benchmarking (`core/benchmark/intelligence.py`, rank-aware metrics
  in `core/benchmark/metrics.py`, `scripts/run_intelligence_benchmark.py`) — Intelligence Layer
  Component H: deterministic, CI-safe evaluators that run the **real** retriever, tool selector +
  profile policy, and reporting engine on synthetic data and score retrieval quality
  (precision@k/recall@k/MRR/mAP/nDCG), tool-selection accuracy with the policy invariants as
  measured outcomes (RESTRICTED never auto-selected, redundancy deferral, state-change approval),
  and reporting quality (confirmed-only, tampered evidence excluded, candidates kept separate).
  A regression gate flags any headline-metric drop and **fails hard on any safety violation**
  regardless of baseline. No live targets, no model calls, cost 0.0; availability honesty is
  preserved (the real catalog stays operator-configured, so selection logic is measured on a
  controlled available registry). Lab-verified by `tests/test_intelligence_benchmark.py`.
  Completes Roadmap 2 (Intelligence Layer, Components A–H).
- Added the reporting engine (`core/reporting/*`) and Nessus import — Intelligence Layer
  Component G: versioned templates (executive/technical/attack-surface/tool-execution/
  evidence-package) rendered to Markdown/HTML/JSON/SARIF, built over a `ReportContext` that
  reuses the existing validated-findings gate and evidence vault. Only independently validated
  findings whose evidence integrity is **re-verified at report time** appear in confirmed
  sections (tampered/missing evidence is excluded, not downgraded silently); unvalidated findings
  and scanner candidates are kept separate and never presented as confirmed, and SARIF emits
  results for confirmed findings only. PDF is produced by printing the HTML — no renderer is
  faked. Adds `import_nessus` to the evidence adapters (requires redaction; items land as
  hypotheses, never validated). Lab-verified by `tests/test_reporting_engine.py`.
- Added agent-to-tool intelligence and the normalized observation model
  (`core/tools/selection.py`, `core/tools/observations.py`, migration
  `013_tool_observations.sql`) — Intelligence Layer Component F: capability-based deterministic
  tool selection (authorized, available, non-redundant; RESTRICTED never auto-selected), and a
  single observation schema with explicit dispositions (DETECTED/CANDIDATE/SUPPORTED/REFUTED/
  INCONCLUSIVE/ERROR) traceable to tool/task/engagement/execution, secret-redacted, and
  correlated into the graph as observed structure (candidates stay leads, never confirmed
  findings or authorization). Lab-verified by `tests/test_observations_selection.py`.
- Added the initial tool adapters (`core/tools/parsers.py`, `core/tools/catalog.py`) —
  Intelligence Layer Component E: real adapters for subfinder/dnsx/httpx/katana/ffuf/nuclei/
  dalfox with real, tested output parsers (nuclei/dalfox results marked CANDIDATE, never
  confirmed), correct execution profiles, and honest availability — binaries are not bundled,
  so each reports `requires_operator_configuration` until installed. No fake integrations; the
  end-to-end path is proven through the Phase 5 broker with a synthetic stand-in. Lab-verified
  by `tests/test_tool_adapters.py`.
- Added the Tool Registry & Adapter Framework (`core/tools/`) — Intelligence Layer Component D:
  an extended ToolDefinition/registry over the Phase 5 worker ToolSpec (capabilities,
  vulnerability classes, honest availability), the four execution profiles
  (PASSIVE/SAFE/ACTIVE_CONTROLLED/RESTRICTED) with a deterministic policy (RESTRICTED never
  auto-selected; approvals for state-changing/restricted), and a brokered adapter contract
  that executes tools only through the Phase 5 worker broker — no raw shell, no bypass. Lab-
  verified by `tests/test_tool_registry.py`.
- Added Validated Experience Memory (`core/experience/`) — Intelligence Layer Component C: a
  dedicated, reusable-across-engagements store whose promotion gate accepts **only**
  independently validated findings (a SUPPORTED Phase 4 validation record) — never a
  hypothesis, refuted or inconclusive test. Records are sanitized (secrets redacted; evidence
  by reference id only), retrieval is similarity-based and advisory (past success is not
  evidence and not authorization), with versioning/confidence-recalculation/deprecation. Lab-
  verified by `tests/test_experience_memory.py`.
- Added Knowledge Graph integration (`core/knowledge/graph_bridge.py`) — Intelligence Layer
  Component B: projects KB patterns and their CWE/CVE/OWASP/CAPEC/ATT&CK references into the
  existing engagement attack graph as inferred knowledge nodes/edges with provenance, plus
  graph-assisted queries (patterns for an endpoint/technology/class, tools for a class,
  weaknesses of a pattern). Extends `core/graph/schema.py` with knowledge node/edge types; the
  authorization trust boundary is preserved — KB content can never create identities, roles,
  permissions or authorization edges (tested). Lab-verified by
  `tests/test_knowledge_graph_integration.py`.
- Added Knowledge Intelligence / RAG (`core/knowledge/`) — Intelligence Layer Component A:
  multi-format KB ingestion (HTML/JSON/JSONL/XML, with safe tag-stripping — no XXE), taxonomy
  reference extraction (CWE/CVE/OWASP/CAPEC/ATT&CK), and a retrieval API with an always-
  functional FTS baseline, an optional embedding seam, and per-agent contextual retrieval.
  Extends the existing KB (provenance, dedup, untrusted-content handling) rather than
  replacing it; retrieval provides knowledge, never authorization. Lab-verified by
  `tests/test_knowledge_intelligence.py`.
- Added the Benchmark & Regression Lab (`core/benchmark/`, `scripts/run_regression_benchmark.py`):
  a deterministic, CI-safe harness that runs synthetic scenarios through the real
  graph→planner→validation pipeline and reports precision/recall/F1, endpoint coverage,
  validated-finding counts, runtime and (synthetic) cost, with a reproducible run manifest
  and a regression-comparison gate. Contacts no live target and calls no model; the
  real-agent benchmark stays separate and gated. Lab-verified by
  `tests/test_benchmark_regression.py`.
- Added Isolated Execution Workers (`core/workers/`, migration `012_worker_executions.sql`):
  a tool registry with injection-safe argument validation, a portable bounded subprocess
  backend (timeout/output/POSIX-rlimit bounds — explicitly not a sandbox), a hardened
  container backend (read-only, cap-drop, no-new-privileges, pids/memory/cpu limits, no
  privileged, no docker socket), and a worker manager with per-engagement artifact
  isolation, resource budgets, observability and cleanup. Lab-verified by
  `tests/test_isolated_workers.py`; see docs/ISOLATED_EXECUTION.md for the threat model.
- Renamed the project to **Witherhoard** (was "Pentest Agent Framework" / "Hackbot"),
  including the GitHub repository (`super-duper-octo-engine` → `witherhoard`).
- Added the Exploit Validation Engine (`core/validation_engine/`, migration
  `011_validation_records.sql`): deterministic oracles that map evidence to SUPPORTED/
  REFUTED/INCONCLUSIVE independently of the proposer, tamper-evident validation records,
  finding-lifecycle integration over the existing state machine, safe retesting
  (FIX_VERIFIED/STILL_PRESENT, no unapproved state-changing retest), and confirmed-only
  reporting. Lab-verified by `tests/test_exploit_validation.py`.
- Added the Adaptive Testing Planner (`core/planner/`, migration `010_adaptive_planner.sql`):
  typed hypothesis lifecycle, evidence-driven candidate generation from the attack graph,
  a deterministic policy layer that gates scope/identity/test-class/state-change (an LLM
  proposal cannot widen authorization), transparent prioritization scoring, a bounded
  adaptive loop whose results change subsequent selection, and per-decision observability.
  Lab-verified by `tests/test_adaptive_planner.py`.
- Added the Attack / Knowledge Graph (`core/graph/`, migration `009_attack_graph.sql`):
  engagement-scoped typed nodes/edges over SQLite with trust-tiered provenance, a control-
  plane-only authorization boundary (untrusted data cannot grant authorization or invent
  identities), Browser-report ingestion, BOLA/BFLA attack-path reasoning, and a planner
  query interface. Lab-verified by `tests/test_attack_graph.py`.
- Added the Browser Intelligence Engine (`core/browser/`): scope-bounded SPA route,
  network and form discovery with normalization/deduplication, coverage accounting,
  secret-safe capture, human-challenge pause, and an injectable driver with an optional
  Playwright backend. Lab-verified by `tests/test_browser_intelligence.py`.
- Added `docs/BROWSER_INTELLIGENCE.md`, `docs/IMPLEMENTATION_STATUS.md` and
  `docs/ROADMAP_IMPLEMENTATION_AUDIT.md` (roadmap audit and phase/capability status).

## 0.1.0 — Bootstrap
- Added hybrid architecture specification.
- Preserved Model 1 baseline.
- Added Claude Code agent, skill, and command scaffolds.
- Added default-deny engagement configuration and Bash tripwire.
- Added SQLite schema, finding/handoff schemas, and bootstrap tests.
