# Architecture and workflows

## 1. System and trust boundaries

EITL splits execution into two trust zones:

- **The platform** (`eitl.web`, `eitl.durable`, `eitl.runtime`) owns the insert-only SQLite
  register, approval seals, OIDC sessions and Temporal workflow orchestration. It never holds
  target case data, the target plugin, the sandbox executor, the source repository or upstream
  model/IdP credentials.
- **The operator side** (`eitl.operator`) owns the target plugin, its sandbox executor and
  receipts, the bare Git repository and the deploy coordinator. The platform reaches it only
  through `ServiceClient` over a closed JSON contract (`run.blacksand.eitl.remote/1`) via a
  short-lived proxy capability, never by URLs supplied from cases, tools or models.

![System and trust boundaries: platform boundary (eitl.web, insert-only SQLite Register, eitl.durable Temporal worker, Temporal + Postgres, external SealKeys) connected via closed JSON Service Proxy to OIDC Provider and operator boundary (Operator Resource, Bare Git & Deploy, Target Plugin, Kubernetes Sandbox Executor)](assets/arch-trust-boundaries.png)

See [remote boundary](remote-boundary.md), [deployment](deployment.md) and [register](register.md).

## 2. Normative ruling lifecycle

Every ruling move is governed by [`src/eitl/lifecycle.yaml`](../src/eitl/lifecycle.yaml) and
enforced in both Python and SQLite triggers. A ruling never skips peer validation, never ships
while disputed, and returns to `draft` whenever its approval subject changes or engineering drops
it from a release candidate.

![Normative ruling lifecycle state diagram: draft to proposed to validated (or disputed after 2 rounds for expert lead decision), then in_release_candidate or expedited to merged, and terminal states reverted or superseded](assets/arch-ruling-lifecycle.png)

See [register](register.md) and [spec](spec.md).

## 3. Case-anchored session and confirm-before-draft flow

The register stores session requests and responses in `sessions` and insert-only `turns` rows.
The assistant's tools (`read_file`, `search`, `edit_file`, `get_case_view`, `list_rulings_in_scope`)
are pure functions over a snapshot of allowlisted files and redacted case data. The assistant
has no access to the plugin, executor, filesystem, or socket. The register requires confirmation
of the one-line restatement before it accepts a draft patch or other triage artifact.

![Sequence diagram of a case-anchored session: expert opens a session, receives a one-line restatement from the pure-tool assistant, confirms intent before any edit, then either drafts an allowlisted ruling patch with conflict review or signs a non-ruling triage artifact](assets/arch-session-flow.png)

See [sessions](sessions.md) and [release](release.md#triage-artifacts).

## 4. Durable execution, effect ledger and evidence gate

Temporal records workflow decisions once, but activities execute at least once. Every external side
effect therefore passes through `eitl.effects.perform` using a deterministic key derived from
`(namespace, workflow_id, activity_id)`. Run IDs and attempt numbers can change across retries,
so each retry reuses the original key.

- **Exactly once:** receivers with durable per-key receipts (`submit_run`, `check`, deploy
  coordinator) return the original result on retry.
- **At most once + `unknown`:** for any lost answer, the key is never re-dispatched. Dependent work
  blocks until the 60-second reconcile sweep reads back the original receipt (`--replay-only`) or
  proves the lost attempt was sealed (`contained`: matching request digest with zero egress and no
  model route).
- **Evidence gate:** recomputes `k = 1 / 5 / 10` classification, Reviewer Judge labels and tripwire
  shifts over pinned records. A real regression blocks approval.

![Flowchart of durable execution, effect ledger and evidence gate: deterministic key check in ledger, sandbox dispatch, receipt vs unknown recovery through 60s replay-only reconcile sweep and sealed-sandbox containment, k=1/5/10 grading and judge, and EvidenceGate pass or block](assets/arch-evidence-ledger.png)

See [evidence](evidence.md) and [durable](durable.md).

## 5. Weekly release, engineering patches and drained deploy

Validated rulings, two-expert golden membership changes, queued engineering patches (with lead
sign-offs on moved cases) and validated golden answer-key corrections batch into a weekly
`ReleaseCandidate` branch (`eitl/<profile>/<iso-week>`), one deterministic commit per item. A full
golden run compares the exact release head against `main` before the expert lead's final review,
fast-forward merge and drain-and-switch deploy.

![Architecture diagram of the weekly release pipeline: approved items feed the Temporal Cutoff ReleaseCandidate workflow (one commit per item), full golden run and drop path, step-up sealed lead final review, fast-forward merge to main, drain-and-switch deploy, urgent expedited path, and per-commit surgical rollback](assets/arch-release-pipeline.png)

See [release](release.md).

## 6. OIDC step-up signing and HMAC approval sealing

A browser session alone can read queues and prepare work, but every approval or governance action
requires a fresh OIDC step-up sign-in (`prompt=login`, `max_age=0`, profile `sign_level`) bound to
the exact command intent digest and sealed with an HMAC-SHA256 key kept outside SQLite. The web
server runs one owner thread for SQLite and session state while running external HTTP calls in a
bounded I/O pool. The server closes the database transaction before any network wait.

![Sequence diagram of OIDC step-up signing and HMAC approval sealing: CSRF-protected action POST creates an intent, PKCE step-up sign-in produces a single-use attestation, confirmation runs BEGIN IMMEDIATE to consume the attestation and seal the row via external SealKeys](assets/arch-stepup-sealing.png)

See [web](web.md) and [register](register.md#seals).

## Further reading

- [Register storage, approval verification, and seals](register.md)
- [Sessions and the session assistant](sessions.md)
- [Targets, evidence, and effects](evidence.md)
- [Durable execution and recovery](durable.md)
- [Golden governance and shipping](release.md)
- [Web requests, signing, and logout](web.md)
- [Remote service boundary](remote-boundary.md)
- [Deployment and backup](deployment.md)
- [Spec interpretations and tests](spec.md)
