# EITL

This repository contains the reference implementation of **Expert-in-the-Loop (EITL)**, an
architecture for changing AI agents based on domain expert feedback. Experts review runs, draft
changes, and validate each other's work against recorded evidence. Engineering reviews the changes
in a weekly release.

The insert-only SQLite register enforces the ruling lifecycle. Temporal runs the workflows,
source control records release changes, the deploy coordinator switches builds, and the web
service exposes the register's commands and queues.

## How the loop works

### 1. Expert session and draft edit

A domain expert reviews a finished run through a redacted case view. The session assistant reads
that view, the expert's verdicts, and any overlapping rulings. It restates the requested change
in one sentence. After the expert confirms it, the assistant can draft a patch. The register
stores the draft in the session. Dry runs use a workspace rebuilt from the pinned base.

![EITL evaluation session: domain expert feedback to the evaluator agent inside a sandboxed copy of traces and codebase](docs/assets/eitl-session.png)

### 2. Peer validation, golden evidence and weekly release

- A second expert validates the ruling against the same approval subject and evidence. Two
  rounds without agreement send the ruling to the expert lead as a dispute. A dispute blocks
  release.
- The evaluation compares the candidate and baseline against a governed golden set with an
  approved answer key. It uses the `k = 1 / 5 / 10` repeat rule and checks results against the
  measured noise floor. A real regression blocks the evidence gate.
- The weekly release branch holds one deterministic commit per included ruling. Engineering
  reviews the changes and can queue broader edits as engineering patches. The full golden run
  must use the exact release head. Each ruling can be reverted by commit.

![EITL weekly lifecycle: expert session, peer validation, dispute escalation, repeated golden-set evidence, and weekly engineering review into Agent version N+1](docs/assets/eitl-lifecycle.png)

The architecture diagrams cover trust boundaries, ruling states, sessions, effect recovery,
release, and signing. See [Architecture and workflows](docs/architecture.md).

## Quickstart

Requires [uv](https://docs.astral.sh/uv/), Python 3.12+ (`.python-version` selects 3.14) and `git`.
The synthetic `refunds` target uses generated cases and a deterministic fake model. Tests avoid
external model calls and run Git with isolated configuration, with signing and hooks off.

```sh
uv sync --frozen                                       # dev + web groups, hashes verified from uv.lock
uv run ruff check .
uv run pytest                                          # default tier excludes temporal and deep tests
uv run python examples/refunds/scripts/conformance.py  # run the refunds target conformance report
```

The durable and deep test tiers use the optional Temporal dependency group.

```sh
uv sync --frozen --all-groups                          # include optional temporal group
uv run python -I scripts/temporal_servers.py           # fetch SHA-256 pinned Temporal servers into .cache/temporal/
uv run --group temporal pytest -m temporal             # workflow tests on the pinned servers
uv run --group temporal pytest -m deep                 # end-to-end: sandboxed attempts, real git, worker kills
uv run python -I examples/refunds/scripts/make_cases.py # regenerate the synthetic cases
```

- `scripts/temporal_servers.py` verifies every downloaded archive and binary by SHA-256; tests
  never download and re-verify cached binaries before use.
- Deep tests that target an external Kubernetes sandbox (`EITL_BLACKSAND`, `BLACKSAND_KUBECTL`,
  `EITL_LAB_*`) skip automatically when those variables aren't set. The native deployment proof
  is opt-in; see [docs/deployment.md](docs/deployment.md).
- Local run output (native proofs, logs, receipts) belongs in `evidence/`, which git ignores.

## What runs

- **Core library** (`src/eitl/`): Python standard library only, centered on an insert-only SQLite
  register with database triggers enforcing lifecycle rules.
- **Temporal worker** (`eitl.durable`, optional group `temporal`): approval runs, noise floors,
  release candidates, engineering runs, deploys, expedites, Schedules and the reconcile sweep.
- **Web service** (`eitl.web`, optional group `web`): server-rendered queues and JSON API with
  OIDC sign-in, single-use step-up signing and back-channel logout.
- **Operator resource** (`eitl.operator`): HTTPS boundary that keeps target data, the plugin,
  the sandbox executor and the source repository on the operator's side.
- **Synthetic `refunds` target** (`examples/refunds/`). Generated cases, an answer key, golden
  membership, a profile, invariants, a plugin, and conformance fixtures.

A checkout doesn't install the package (`package = false`): `PYTHONPATH=src uv run python -m eitl.web
--config web.toml --register module:open_register` starts the web service, where
`open_register(identities, signing, seals)` returns the `Register`. The container image in
`deploy/` installs it as `python -I -B -m eitl.runtime web|worker|check`.

## Repository map

| Path | Responsibility | Contract |
|---|---|---|
| `docs/architecture.md` | Detailed architecture, trust-boundary and workflow diagrams | [architecture](docs/architecture.md) |
| `src/eitl/lifecycle.yaml`, `lifecycle.py` | Normative EITL transition table and strict loader | [register](docs/register.md) |
| `register.py`, `schema.py`, `canonical.py` | Rulings, versions, approval subjects, signatures, transitions, receipts | [register](docs/register.md) |
| `identity.py`, `seals.py` | Identity adapters, signing policy, HMAC approval seals | [register](docs/register.md) |
| `plugin.py`, `conformance.py`, `execution.py` | Target plugin protocol, conformance kit, executor interface | [evidence](docs/evidence.md) |
| `evidence.py`, `evaluation.py`, `gates.py` | Evaluation policy, `k = 1/5/10` classification, reviewer judge, evidence gate | [evidence](docs/evidence.md) |
| `ledger.py`, `effects.py` | Effect keys, insert-only effect ledger, exactly-once and `unknown` | [evidence](docs/evidence.md) |
| `durable/`, `blacksand.py` | Temporal workflows, activities, reconcile sweep, sandbox executor | [durable](docs/durable.md) |
| `golden.py`, `release.py`, `git.py`, `deploy.py` | Golden governance, weekly release candidates, ref moves, deploys | [release](docs/release.md) |
| `sessions.py`, `assistant.py`, `providers.py` | Case-anchored sessions, pure-tool assistant loop, model provider interface | [sessions](docs/sessions.md) |
| `web/`, `io_work.py` | Pages, API, OIDC sign-in, step-up, back-channel logout, bounded I/O | [web](docs/web.md) |
| `remote.py`, `remote_contract.py`, `service_client.py`, `proxy_model.py`, `operator/` | Closed JSON platform/operator boundary | [remote boundary](docs/remote-boundary.md) |
| `runtime/`, `health.py`, `deploy/` | Deployed composition, exec probes, encrypted backup/restore, image and manifests | [deployment](docs/deployment.md) |
| `examples/refunds/` | Synthetic refunds target, plugin, conformance kit and end-to-end tests | [evidence](docs/evidence.md) |
| `scripts/temporal_servers.py` | Fetches SHA-256 pinned Temporal servers for local tests | its docstring |
| `tests/`, `examples/refunds/tests/` | Requirement tests, fixtures and Temporal replay corpus | [spec](docs/spec.md) |

Unprefixed modules live under `src/eitl/`.

## Security model

- **Trust boundaries.** The register's SQLite triggers hold on every connection, including
  hand-typed SQL. The platform (web, worker) never holds target data, the executor, the source
  repository or upstream credentials; it reaches them only through the operator resource's closed
  JSON contract. The plugin is the only route to case data and target execution, and target code
  runs only in a sandbox from a staged, content-addressed tree.
- **What counts as an approval.** A signature row counts only when its HMAC-SHA256 seal verifies
  under a configured key and the verifier confirms the signer's role at signing, the allowed
  decision and a surviving identity mapping. Production signing requires a fresh step-up sign-in
  attestation, which the register consumes once. The two-person rule compares canonical
  person IDs.
- **Where credentials and keys live.** Seal keys, TLS keys, the proxy capability, the Temporal
  client key and the backup key live in private files outside the repository and database, read
  into memory. Deployed, OIDC client secrets, resource JWTs and upstream credentials stay on the
  proxy or operator side. No key, token or credential enters SQLite, evidence or Temporal history.
- **Exactly once, or at most once plus `unknown`.** An effect whose receiver keeps a durable
  receipt per key is exactly once. Any other effect is at most once: a started key is never
  dispatched again. A lost answer becomes `unknown` and blocks dependent work until recorded
  evidence resolves it. See [Effects and receipts](docs/evidence.md#effects-and-receipts).

## Limits

- One web replica and one register owner. Browser sessions are in memory, so a restart signs
  everyone out; distributed sessions aren't supported.
- Source control is one operator-owned local bare repository; ref moves assume the repository's
  disk is local to every sender and resolver. EITL has no hosted Git or PR adapter.
- The deploy coordinator is the reference implementation; EITL deploys no hosted application.
  The only real model adapter is `ResponsesProvider` through the proxy (no Claude or OpenAI Agents
  SDK adapter).
- Signature verification requires trust in the service and its HMAC keys.
- Stores aren't migrated: a register or plugin store of another schema version refuses to open and
  must be recreated.
- Only rulings take the expedited path. Tickets and tolerances are records: closing a ticket and
  applying a tolerance in grading aren't modeled.
- Conflict review is mechanical and advisory: it lists every scope-overlapping approved ruling and
  never blocks.
- Engineers can open a patch without signing. An operator queues it with a step-up attestation.
- A custom synchronous assistant's 60 s deadline is checked before each model request and can't
  interrupt a call already waiting; the proxy adapters carry their own deadlines.
- Temporal must be a dedicated installation. NetworkPolicy needs an enforcing CNI; the tests
  establish the local Cilium profile only.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
