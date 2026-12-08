# Parallel Multi-Agent Orchestration

How Witherhoard runs several specialists on one engagement at the same time, what each
component is responsible for, and which of it is proven rather than described.

Status: **implemented and tested** except where the "Experimental and not yet proven" section
below says otherwise. The reasoning backend used in every automated test is a controlled
scripted provider; the real Claude Code CLI provider is implemented and exercised by
`tests/test_live_provider_integration.py`, which is skipped unless credentials are present.

---

## 1. Who does what

These names are used precisely throughout the code and the rest of this document.

| Component | Module | Responsibility | Explicitly *not* its job |
|---|---|---|---|
| **Planner** | `core/llm_orchestrator.py` | Turn an engagement into a validated plan. Asks a provider for JSON, checks it against the planning contract, feeds specific corrections back, and stops after a bounded number of attempts. | Executing anything; deciding what is allowed. |
| **Planning contract** | `core/planning_contract.py` | The single definition of a valid plan: the schema, the real Skill Registry vocabulary, mandatory tag groups, and human-readable correction feedback. | Judging security policy. |
| **Orchestrator** | `core/orchestrator/controller.py` | The control loop: observe → plan → execute → evaluate, repeated. Reprioritises queued work from what is now known, notices unproductive branches, decides when to stop. | Running tasks itself; overriding policy. |
| **Scheduler** | `core/scheduler/scheduler.py` | Execute one dependency layer concurrently: claim tasks, respect `depends_on`, enforce worker limits, handle timeouts, cancellation and worker loss. | Deciding *what* to investigate. |
| **Specialist agent** | `.claude/agents/*.md` + `core/dispatch.py` | One task, one identity, one contract, injected Skills, an isolated session, a validated handoff. | Choosing its own tools or widening its scope. |
| **Agent session** | `core/agents/session.py` | The runtime identity of a specialist instance: state machine, lease, heartbeat, provenance, isolated per-session state, millisecond execution window. | Holding engagement-wide state. |
| **Worker** | `concurrent.futures` thread + `core/worker_manager.py` | The execution context a specialist runs in. One SQLite connection per worker; container isolation for tool runs. | Any policy decision. |
| **Execution Broker** | `core/active_executor.py`, `core/auth/broker_transport.py` | The *only* path to the network. Scope, method, rate, concurrency, window, response-size, evidence capture. | Being a sandbox. |
| **Shared intelligence** | `core/intelligence/bus.py` | Publish and consume discoveries across specialists, deduplicated by content digest, projected into the Attack Graph. | Deciding truth. |
| **Validation** | `core/validation_engine/` | Map evidence to a disposition independently of whoever proposed it; adjudicate shared hypotheses as Confirmed / Likely / Inconclusive / Rejected with full provenance. | Taking an agent's word for it. |
| **Budget ledger** | `core/budget.py` | The one place a request is charged, atomically, shared by manual and orchestrated execution. | Inventing a quota that was not configured. |

### Two kinds of concurrency, never confused

* **Agent concurrency** (`agent_concurrency`, default 4, maximum 12) — how many specialists
  *reason* at once. A scheduling property. Raising it does not touch the target.
* **Target concurrency** (`target_concurrency`, default 1, maximum 4) — how many broker
  requests may be in flight against the engagement at once.
* **Request rate** (`requests_per_second`, maximum 5) — enforced engagement-wide and
  *independently* of target concurrency. Raising concurrency lets requests overlap; it never
  lets them go out faster.

All three are defined once, in `core/execution_policy.py`.

---

## 2. The control loop

```
                 ┌──────────────── Orchestrator (controller.py) ────────────────┐
                 │                                                             │
   observe ──────┤ task statuses · discovery bus · assets without coverage ·    │
                 │ open vs refuted hypotheses · budget · sessions · blockers    │
                 │                                                             │
   plan ─────────┤ stop? reprioritise queued work? which branch is unproductive?│
                 │                                                             │
   execute ──────┤──► Scheduler: one dependency layer, N specialists at once ───┤
                 │         │                                                    │
                 │         ├─► worker ─► dispatch_task ─► Skill Binding ─► provider
                 │         │                  │                                 │
                 │         │                  └─► handoff schema ─► discovery bus
                 │         │                                     └─► proposal adjudication
                 │                                                             │
   evaluate ─────┤ new discoveries? new tasks? progress? continue or stop ──────┤
                 └─────────────────────────────────────────────────────────────┘
```

The scheduler runs **one wave per cycle** when driven by the orchestrator
(`SchedulerOptions.max_waves=1`), so the loop genuinely re-observes between dependency layers.
Run standalone, it drains the whole DAG. Every cycle's observation and decision is persisted in
`orchestrator_cycles`, so "why did it replan?" has an answer afterwards.

Replanning is deliberately conservative: a cycle whose opening state is identical to the
previous cycle's opening state stops with `no_progress_since_the_previous_cycle` rather than
spinning. A drained queue stops with `no_queued_work` — a different thing, and reported as such.

---

## 3. Why threads

Specialists spend nearly all their time waiting — on a provider, then on the broker. The
scheduler uses a `ThreadPoolExecutor` with `wait(FIRST_COMPLETED)`:

* `sqlite3` connections are bound to their creating thread, so each worker opens its own
  `Workflow`. This is why the handoff hook is handed the worker's *own* workflow: opening a
  second connection inside a worker that already holds the write lock deadlocks.
* Processes would need the state layer to be picklable and buy nothing for IO-bound work.
* `asyncio` would require every layer down to `subprocess` and `sqlite3` to be async; the
  broker and the ledger are deliberately synchronous and transactional.

**`asyncio.gather` over subprocesses would not be a scheduler.** What makes this one is that it
claims tasks (in-process *and* via a database compare-and-swap, so two schedulers on one
engagement cannot double-run a task), orders ready work by priority and by how much it unblocks,
enforces limits, times tasks out, cancels gracefully, reconciles after worker loss, and persists
every state transition.

---

## 4. Evidence of real concurrency

Two independent measurements, never inferred from total runtime:

1. **In-process probe** — `ConcurrencyProbe` records the maximum number of simultaneously
   active provider calls and the pairs whose windows genuinely overlapped.
2. **Persisted session windows** — `agent_sessions.started_epoch` / `finished_epoch`, at
   millisecond resolution, written by the framework itself during the run. `concurrency_windows()`
   reports `peak_simultaneous_sessions` and `overlapping_pairs` with session IDs, agent names,
   task IDs and overlap durations.

The second is the one that matters: it is the framework's own record, readable long after the
run, and it agrees with the first.

From `scripts/demo_parallel_orchestration.py` (7 tasks, 4 workers):

```
peak_simultaneous_sessions: 4      overlapping_pairs: 6
discoveries shared: 5 across 2 publishers
autonomous proposals: 1 accepted (passed_deterministic_policy), executed in a later cycle
cycles: 4      status: completed
```

---

## 5. Security properties that parallelism does not change

Every one of these is enforced where requests are actually serialised — in the database — not
in a single process's memory, so it binds across threads *and* processes:

* **Scope** is validated per request. `tests/test_broker_under_concurrency.py` refuses the same
  out-of-scope host on every one of ten threads, and refuses an in-scope asset that is outside
  the task's own subset.
* **The execution slot** is a database lease. At most `target_concurrency` broker requests are
  in flight; expired leases from dead workers are reclaimed; if capacity never frees, the
  request is **refused**, not sent anyway.
* **The request rate** stays engagement-wide. With `target_concurrency=4` and
  `requests_per_second=5`, six competing threads still start no faster than 5/s.
* **The budget**, when an operator configures one, is reserved inside a single
  `BEGIN IMMEDIATE`. Twenty threads against a quota of six charge exactly six. A dispatched
  request is charged even if it then fails.
* **Skill Binding** fails closed. A task whose tags select no Skill never runs; the gate is
  never widened to accept a Skill that does not exist.
* **Tool grants** are per task: an active task gets `("Bash",)`, a passive one gets `()`.
  An autonomously proposed task is always passive and therefore always gets an empty tool set.
* **Autonomy cannot exceed policy.** A proposal may not authorize active testing, attach an
  identity, pin a request manifest, exceed the proposing handoff's scope, or duplicate an
  existing investigation. Adjudication is deterministic; no model is consulted.
* **An agent cannot confirm its own hypothesis.** Independent means a different agent, a
  different session *and* a different task. Self-corroboration is recorded and capped at
  `likely`, whatever evidence it carries.
* **Recovery never re-sends.** A task interrupted after a request may have been dispatched is
  held for the operator; only a task with nothing dispatched is requeued.

---

## 6. Running it

Sequential (unchanged default):

```
python scripts/run_orchestrator.py --engagement-id ENG --model MODEL
```

Concurrent and adaptive:

```
python scripts/run_orchestrator.py --engagement-id ENG --model MODEL \
    --adaptive --max-workers 4 --max-cycles 4
```

Resume an interrupted engagement (reconciles first, holds anything that may have been
dispatched):

```
python scripts/run_orchestrator.py --engagement-id ENG --model MODEL --adaptive --recover
```

Controlled demonstration, no model calls and no network activity:

```
python scripts/demo_parallel_orchestration.py --max-workers 4 --evidence-out evidence.json
```

Sequential versus concurrent on the same plan:

```
python scripts/benchmark_orchestration.py --repeats 3
```

Live provider integration (billed; needs an authenticated CLI):

```
WITHERHOARD_LIVE_PROVIDER=1 python -m unittest tests.test_live_provider_integration
```

---

## 7. Provider abstraction

`core/providers/` defines `Provider.complete(ProviderRequest) -> ProviderResult`. The framework
owns orchestration, state, policy, execution and evidence; a provider supplies reasoning only.

* `config/models.json` sets a default provider, per-agent provider and model, and
  `model_by_complexity` for per-task selection.
* An unknown provider name is a **configuration error**, never a silent fallback. Only backends
  that have genuinely run are registered: `BUILTIN_PROVIDERS` contains `claude-code-cli` alone.
* An active task resolves through `require_tool_capable`, which refuses a reasoning-only backend.
* The provider, model and token counts actually used are recorded on the agent session and in
  the `planner.attempt` audit events.
* Every backend presents one failure type (`ProviderError` / `ProviderTimeout`). The CLI
  provider reads its diagnostics from whichever stream carried them: the CLI writes an auth
  failure to *stdout* and may exit either 0 or 1, so neither the exit code nor stderr alone is
  enough.

Adding a provider means adding a class and one registry entry. No scheduler, broker or
validation code changes.

---

## 8. Experimental and not yet proven

Stated plainly, as required:

* **Live multi-agent runs against the real Claude CLI have not been executed here.** The CLI is
  installed in the development environment but not authenticated (HTTP 401), so
  `tests/test_live_provider_integration.py` skips. Every concurrency, scheduling, sharing,
  adjudication and recovery claim in this document is proven with a scripted reasoning backend
  and the framework's own persisted records; the reasoning quality of a live run is not.
* **The benchmark measures scheduling, not assessment quality.** It compares the two engines on
  the same plan with the same simulated provider latency. It says nothing about finding
  accuracy or coverage, and nothing about speed against a live target — the request rate is
  governed by limits the benchmark does not vary.
* **Multi-process concurrency** is supported by the database leases and compare-and-swap claims,
  and is covered by tests that use independent connections, but the shipped entry points run a
  single process with multiple worker threads.
* **Adaptive reprioritisation** currently uses one signal: whether a queued task's assets have
  peer discoveries. It is deliberately simple and conservative.
* **`core/providers/scripted.py` is a test double** and is never registered as a selectable
  provider. It cannot be chosen by configuration alone.
