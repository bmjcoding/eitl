# Targets, evidence and effects

## The plugin and the target

A target is reached only through its plugin (`eitl.plugin.Plugin`); `get_artifacts` returns only
the files the profile's patch allowlist covers. The reference plugin
(`examples/refunds/refunds/plugin.py`, see `read_source`) reads its source only as single-linked
regular files beneath a root opened without following links; any link is `SourceRefused`.

**What a check binds.** A target version is a content-addressed tree holding everything that
executes and its data: code, the vendored provider module, rules and prompt. Checks and attempts run
in the sandbox from a staged copy of the stored tree. Check evidence records `execution = {tree,
runtime, config, model route}` and its `execution_digest`; `config` is the deployment's
`ExecutionConfig` (the interpreter argv inside the runtime, the runtime image by digest, and the
exact public and private egress allowlists). A run whose runtime, configuration or model route
differs from its check is refused (`stale_check`). A ruling's `evidence.candidate_manifest` carries
the `execution_digest`, so approvals bind it through the subject. `LocalExecutor` is a development
stub: a scrubbed subprocess per attempt, read-only inputs, captured writes, each run key at most
once.

**The conformance kit** (`eitl.conformance`, kit 0.2, protocol 0.1; its docstring states the
checks) plants a canary in every sensitive field and scans every channel. With the harness's
`source_variant(kind, canary)` hook, each linked source variant must raise `SourceRefused`; without
it, ingestion is reported untested. `add_profile` refuses a profile without its plugin's passing
report at this protocol version. Fixture data is fake: `Test Customer NNN`, emails on `example.test`.

## Evaluation

| Piece | Contract |
|---|---|
| Policy | `[evaluation]` in `profile.toml`: criteria with id, role, definition, evidence, scope, acceptance, repeats and coverage. `k_rule = "eitl-v0.1"` selects the spec's rule; its thresholds are constants in `evidence.py`. A required criterion whose definition is `pending` can't establish readiness. |
| Classification | `classify()`. k = 1 per arm only after three identical baseline repeats. Otherwise k = 5: a difference of 3 classifies; at most 1 with both arms at 4+ or at 1- is unchanged. Otherwise k = 10: 4 classifies; at most 1 with 9+ or 1- is unchanged. Otherwise undecided. An errored, timed-out or lost attempt counts neither way; each execution (operation, case, repeat, criterion) counts once. |
| Baselines and arms | A record's id is the digest of its reference execution, every attempt and inputs digest, expected-answer revisions, grader, policy and the ledger effects that submitted its operations, so different criteria never share an id. A compatible completed baseline is reused only while every effect behind it is settled. |
| Arms bound to receipts | Every gate reads arms through `bound_arm`: each operation was submitted by a recorded effect naming the arm's check and kind and ran exactly the planned attempts, and each is graded once from its own execution evidence. `record_arm` applies the same check. |
| Noise floor | `NoiseFloor` runs the reference against itself. A criterion that classifies anything but unchanged or undecided against itself is unstable: its regressions still fail; its improvements and unchanged results are undecided. |
| Reviewer | An LLM judge behind `ModelProvider` labels each regressed case `intended`, `real` or `cannot_judge`. Labels stay withheld until a passing qualification (zero real-called-intended, no missing labels) is bound to its model, prompt and version. |
| Expected-answer revisions | An expert can adjudicate only a `cannot_judge` label. The author and then a different expert sign a revision manifest for one case. The register checks that it covers every criterion that regressed on that case. The plugin materializes a new answer-key tree after both signatures. The evaluation regrades both arms from retained artifacts. Pinning the result creates a new approval subject in draft. A `real` regression blocks the gate. Reverting the tree change restores the prior expected answer. |
| Cached tiers | A `cached` request runs every attempt and records `reuse unavailable: dependencies not demonstrated`. |
| Tripwire | The largest shift in any value's share of the profile's `tripwire_outcome` field between the arms, each matched case weighted equally. Past `tripwire_max_shift_pct` it trips, and with nothing to compare it trips. It needs the expert lead's clearance to validate, release or merge, and always refuses the expedited route. |

**`EvidenceGate`** resolves every id a subject pins and recomputes classification over the whole
required plan (non-stale golden cases plus the triggering case, times every required criterion). For
a ruling it passes only when the triggering case improves, nothing required regresses or is undecided,
the check and every invariant pass, and the key used contains a revision signed for this
comparison for every changed expected answer. A tripped tripwire blocks validation, release, and
merge until the lead clears it. Proposal can proceed with a tripped tripwire. Expedite always
requires an untripped tripwire. The base is the reference check's own tree, which the candidate check shares. Missing,
expired, duplicated or inconsistent evidence, and any started or unknown effect behind the
evaluation or either arm, is undecided. Only `pass` lets a command proceed.

## Effects and receipts

Every external effect goes through `eitl.effects.perform` with the key `"eitl-" +
sha256(canonical_json({ns, workflow_id, activity_id}))[:40]`. The workflow id is the digest of the
canonical request and the activity id names the occurrence (`check/candidate`, `submit/baseline/0`,
`attempt/<case>/<repeat>`). Run ids and attempt numbers aren't in it, so the key survives retries,
restarts and resets. The ledger's event order and resolution rules are in the `ledger.py` docstring;
in short:

- Before any dispatch or cached return, the ledger compares the stored intent (kind, target, request
  digest) in one transaction; a changed request under a known key is refused and the original
  stands.
- **Exactly once:** a receiver that keeps a durable receipt per key (the plugin's `submit_run` and
  `check`, the deploy coordinator) returns the original result on retry.
- **At most once plus `unknown`:** for any other receiver, once `started` is recorded the key is
  never dispatched again, and a lost answer becomes `unknown`, blocking everything that depends on
  it. It resolves `performed` with a late result or a positive read-back that passes `perform`'s
  result check, or `not_performed` only with proof that the sender's authority ended plus a negative
  read-back, both from the effect's own recorded receiver; the ledger binds that proof to the
  target, key and request digest.
- **Command receipts** make register commands from workflows exactly once: the change and its result
  commit in one transaction, the same request returns the stored result, and a changed request is
  refused.
- **Planned attempts** are effects: a submission registers one intent per attempt after claiming its
  own key and before the plugin queues anything. The plugin claims each attempt durably before it
  runs and stores its receipt with its result; a claim without a receipt after a restart is
  `unknown`, never rerun, and never counts for approval.
- **Containment:** an unknown attempt whose claim is exactly the recorded request (`request_sha256
  == substrate_request_digest(recorded)`) and whose request granted no egress is `contained`: it
  never counts but stops blocking successors. `LocalExecutor` attempts are never contained.
- The plugin exports a graded value only if the target's rules allow it, and model metadata only
  if it is the configured route; anything else is `invalid_output`. A full-case grant is a ledger
  effect too, at most once, and its token never reaches the register.
