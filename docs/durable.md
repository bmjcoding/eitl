# Durable execution

`eitl.durable` runs long work on Temporal (`uv sync --group temporal`, `temporalio==1.34.0`,
hash-locked); the core never imports it. Temporal records each workflow decision once, but
activities are at least once, so every external effect goes through the ledger
([evidence](evidence.md#effects-and-receipts)). The register still owns every decision.

## Workflows

| Workflow | Started by | Does |
|---|---|---|
| `ApprovalRun` | `start_approval_run` | Check, baseline (reused if compatible), candidate dry run, grading, classification, extension of undecided cases to k = 5 then 10, reviewer labels, the evaluation record. |
| `NoiseFloor` | `start_noise_floor` | The reference against itself. |
| `ReleaseCandidate` | `Cutoff`, `start_release_candidate` | Id `eitl/release/<profile>/<iso-week>`. Builds, moves the branch, opens the PR and runs the full run; given a head, it only reruns the full run. |
| `EngineeringRun` | `start_engineering_run` | The release base against an engineering patch on it ([release](release.md#engineering-patches)). |
| `Deploy`, `Expedite` | `start_deploy`, `start_expedite` | Drained deploys in the `deploy/<profile>` scope. |
| `Cutoff` | `schedule_cutoff` (a Schedule per profile) | Starts that week's `ReleaseCandidate` under its own id; a second firing attaches. |
| `StalenessQueue` | `schedule_staleness` (`MONTHLY`: weekdays among the 1st to 3rd, 08:00) | Delivers main's stale golden cases to the lead's queue, once per profile per month (a receipt). |

Merge, drop and review are people's register commands; workflow ref moves use `Register.ref_move`.

## Starting and scopes

The `durable/worker.py` docstring states how a start is checked and reserved and what the sweep
does. A trigger keeps one live reservation per scope for any connection; a request that ran never
starts again; a workflow that can't be found is never treated as closed; every dispatch rechecks
the reservation and its predecessors in the claim's own transaction.

## Activities and history

- Inputs and outputs are typed DTOs whose fields are digests, ids, names, enums, counts or declared
  patterns. Each activity body is inside one sanitising boundary that lets out only fixed codes,
  with no cause, context or details; cancellation stays cancellation; the data converter drops stack
  traces; workers identify as `eitl`, never as a host.
- Timeouts: effects 60 s start-to-close and 5 min schedule-to-close, 3 attempts; checks 40 min and
  45 min (a 60 s command, the runner's 1800 s allowance, 300 s termination grace and the receipt
  read); deploys 30 min with a 30 s heartbeat and 1 h overall. Timeout values can change compatibly;
  activity types, ids and ordering can't.
- `examples/refunds/tests/histories/` is the replay corpus; `test_replay.py` replays it through the
  current workflow code. Incompatible changes need `workflow.patched`.

## The reconcile sweep

`reconcile` runs at worker start, every `SWEEP_EVERY` (60 s) under supervision, and before every
start. The library's `sweep_forever` stops the worker after `SWEEP_FAILURES` (3) consecutive failures;
`eitl.runtime worker` stops on its first failed periodic sweep. Its supervisor restarts it. After
committing its own bookkeeping it reads back at most `RECOVER_PER_SWEEP` (8) lost checks and attempts
within `RECOVER_BUDGET_S` (30 s), most overdue first, with short per-read deadlines and backoff;
admission and worker start read none.

Ref moves and other `outside-temporal/...` reservations reconcile through their effects, not
Temporal, and are released once settled or, with nothing claimed, after the move's deadline.

## The Blacksand executor

`BlacksandExecutor(blacksand, receipts, image)` runs each check and attempt as one `blacksand k8s
run --agent command` call keyed by the run key; the `blacksand.py` docstring states what a receipt
means. Configuration: `ExecutionConfig(interpreter=RUNTIME_PYTHON, image=RUNTIME_IMAGE)`, where
`RUNTIME_IMAGE` is `python:3.14-slim-trixie` pinned by digest (with the `sh`, `cat` and GNU `tar`
the substrate needs) and is the default when a request names no image.

- **Reads are replay-only.** The plugin records each attempt's full run request before dispatch. A
  lost answer is read back with exactly that request through `read_receipt` (`k8s run
  --replay-only`), which never claims or launches, even if a receipt is gone, and never falls back
  to `run` against a CLI without `--replay-only`. Ordinary `run` is dispatch; a budget or a
  completed status doesn't make it a read.
- **Leases.** A claim belongs to its dispatcher for the request's timeout plus the runner allowance:
  60 s + 1800 s + 300 s, about 36 minutes. Until then nobody else decides the attempt's outcome, so
  an attempt whose worker died is neither retried nor recovered for that long. After it the attempt
  is `unknown` to everyone, and any result, delivered or read back, is a late result appended to it:
  it never counts and never changes pinned evidence. The dispatcher reads its own receipt back at
  once when only its answer was lost.
- **Checks keep their original execution.** Before dispatch one durable owner stores the caller
  digest, base, patch and candidate metadata, execution binding and full request under
  `check/<original key>`. Retries only read. The final check record and receipt reference commit
  together; an invalid patch commits a negative result without a sandbox. A quiescent execution
  failure is a failed check; missing, incomplete or mismatched receipts stay unknown. A late check
  resolves its original effect without restarting its workflow.
- **The plugin store** records `user_version` 3 and is checked against its expected schema on every
  open. Another version refuses as `outdated_store`, an altered schema as `corrupt_store`; stores
  aren't migrated. Attempt history can't be replaced row by row.

**Operator requirements.**

- The runner is operator-side only: a process outside the cluster holding the operator's kubeconfig.
  EITL's Pod has no Kubernetes authority.
- Run `blacksand k8s setup --receipts DIR` once on the runner, on a durable local disk, and give the
  executor the same `DIR`. Use one runner and one receipts root per cluster, and never point a root
  at another kubeconfig or context: the root is the only record of which keys ran, and a record
  names the node, not the cluster.
- Never delete receipts. A deleted completed receipt loses its result, which stays unknown.
- A root without `READY` is ambiguity, not absence: `launched()` answers yes and the attempt is
  `unknown`.
