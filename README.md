# EITL

EITL is a reference implementation of the **Expert-in-the-Loop (EITL) Lifecycle Specification**
(draft v0.1). EITL turns a domain expert's judgment about an AI system's output into a reviewed,
tested, revertible change to that system. The core rule: a ruling ships only after a second expert
validates it against frozen evidence. EITL's register decides every lifecycle move; Temporal,
source control, the deploy coordinator and the web service carry out or present those decisions and
never make them.

## What runs

- **The library** (`src/eitl/`): standard library only, around an insert-only SQLite register.
- **The Temporal worker** (`eitl.durable`, group `temporal`): evidence runs, release candidates,
  engineering runs, deploys, expedites, their Schedules and the reconcile sweep.
- **The web service** (`eitl.web`, group `web`): pages and a JSON API with OIDC sign-in and step-up.
- **The operator resource** (`eitl.operator`): the HTTPS service that owns the target plugin, its
  executor and the source repository on the operator's side.
- **The `refunds` target** (`examples/refunds/`): a synthetic refunds agent with 50 fake cases, its
  answer key, golden membership, profile and plugin. Its model, the reviewer judge and the session
  assistant's model are deterministic fakes behind `ModelProvider`; tests call no real model.

## Repository map

| Path | Responsibility | Contract |
|---|---|---|
| `src/eitl/lifecycle.yaml`, `lifecycle.py` | The spec's normative transition file, verbatim, and its strict loader | [register](docs/register.md) |
| `register.py`, `schema.py`, `canonical.py` | Rulings, versions, approval subjects, signatures, transitions, receipts | [register](docs/register.md) |
| `identity.py`, `seals.py` | Identity adapters, signing policy, HMAC approval seals | [register](docs/register.md) |
| `plugin.py`, `conformance.py`, `execution.py` | The plugin protocol, the conformance kit, the executor interface | [evidence](docs/evidence.md) |
| `evidence.py`, `evaluation.py`, `gates.py` | Evaluation policy, classification, the reviewer, the evidence gate | [evidence](docs/evidence.md) |
| `ledger.py`, `effects.py` | Effect keys, the ledger, exactly-once and `unknown` | [evidence](docs/evidence.md) |
| `durable/`, `blacksand.py` | Workflows, activities, the sweep, the Blacksand executor | [durable](docs/durable.md) |
| `golden.py`, `release.py`, `git.py`, `deploy.py` | Golden governance, release candidates, ref moves, deploys | [release](docs/release.md) |
| `sessions.py`, `assistant.py`, `providers.py` | Case-anchored sessions and the session assistant | [sessions](docs/sessions.md) |
| `web/`, `io_work.py` | Pages, API, sign-in, step-up, logout, bounded I/O | [web](docs/web.md) |
| `remote.py`, `remote_contract.py`, `service_client.py`, `proxy_model.py`, `operator/` | The platform/operator boundary | [remote boundary](docs/remote-boundary.md) |
| `runtime/`, `health.py`, `deploy/` | Deployed composition, probes, backup, image and manifests | [deployment](docs/deployment.md) |
| `examples/refunds/` | The synthetic target, its plugin and its end-to-end tests | [evidence](docs/evidence.md) |
| `scripts/temporal_servers.py` | Fetches the pinned Temporal servers the tests use | its docstring |
| `tests/`, `examples/refunds/tests/` | Requirement tests, fixtures and the replay corpus | [spec](docs/spec.md) |

Unprefixed modules are in `src/eitl/`. Each module's docstring states its own contract; the docs
cover what spans modules.

## Install and run

Needs [uv](https://docs.astral.sh/uv/), Python 3.12 or later (`.python-version` selects 3.14) and
git. Tests run git with no global or system configuration, so local signing or hook settings never
touch their repositories.

```sh
uv sync --frozen --all-groups                    # every group, hashes from uv.lock
uv run pytest                                    # fast tier: excludes `temporal` and `deep`
uv run python -I scripts/temporal_servers.py     # pinned servers into .cache/temporal/
uv run --group temporal pytest -m temporal       # workflow tests on the pinned servers
uv run --group temporal pytest -m deep           # end-to-end: sandboxed attempts, real git, worker kills
ruff check .                                     # line length 110; ruff isn't in uv.lock
uv run python examples/refunds/scripts/conformance.py    # prints the refunds conformance report
uv run python -I examples/refunds/scripts/make_cases.py  # regenerates the fake data identically
```

- Default groups are `dev` and `web` (the fast tier runs the web tests); the lock uses `exclude-newer`.
- `scripts/temporal_servers.py` fetches the pinned Temporal servers and checks each archive and
  binary by SHA-256; tests never download, and re-verify the cached binaries before use.
- Deep tests that need a Blacksand checkout or cluster (`EITL_BLACKSAND`, `BLACKSAND_KUBECTL`,
  `EITL_LAB_*`) skip without them. The native deployment test is opt-in; see
  [deployment](docs/deployment.md).
- Local run output (native proofs, logs, receipts) goes in `evidence/`, which git ignores.

A checkout doesn't install the package (`package = false`): `PYTHONPATH=src uv run python -m eitl.web
--config web.toml --register module:open_register` serves the web service, where `open_register(identities,
signing, seals)` returns the `Register`. The image installs it: `python -I -B -m eitl.runtime web|worker|check`.

## Security model

- **Trust boundaries.** The register's triggers hold for every SQL connection, including hand-typed
  SQL. The platform (web, worker) never holds target data, the executor, the source repository or
  upstream credentials; it reaches them only through the operator resource's closed JSON contract.
  The plugin is the only route to case data and target execution, and target code runs only in the
  sandbox from a staged, content-addressed tree.
- **What counts as an approval.** A signature row counts only when its HMAC-SHA256 seal verifies
  under a configured key and the verifier confirms the signer's role at signing, the allowed
  decision and a surviving identity mapping. Production signing needs a fresh step-up sign-in
  attestation, consumed once. Rows written any other way, even naming the real lead, count for
  nothing. The two-person rule compares canonical persons, never logins.
- **Where credentials and keys live.** Seal keys, TLS keys, the proxy capability, the Temporal
  client key and the backup key are private files outside the repository and the database, read into
  memory. Deployed, OIDC client secrets, resource JWTs and upstream credentials stay on the proxy
  or operator side. No key, token or credential enters SQLite, evidence or Temporal history.
- **Exactly once, or at most once plus `unknown`.** An effect whose receiver keeps a durable receipt
  per key is exactly once. Any other effect is at most once: a started key is never dispatched
  again, and a lost answer is a loud `unknown` that blocks dependent work until recorded evidence
  resolves it, never a person's word ([evidence](docs/evidence.md)).

## Limits

- One web replica and one register owner. Browser sessions are in memory, so a restart signs
  everyone out; distributed sessions aren't supported.
- Source control is one operator-owned local bare repository; ref moves assume the repository's disk
  is local to every sender and resolver. EITL has no hosted Git or PR adapter.
- The deploy coordinator is the reference one; EITL deploys no hosted application. The only real
  model adapter is `ResponsesProvider` through the proxy (no Claude or OpenAI Agents SDK adapter).
- Signatures are service-issued HMAC receipts, not public-key signatures; they don't prove
  authorship to anyone who doesn't trust the service and its keys.
- Stores aren't migrated: a register or plugin store of another schema version refuses to open and
  must be recreated.
- Only rulings take the expedited path. Tickets and tolerances are records: closing a ticket and
  applying a tolerance in grading aren't modelled.
- The conflict review is mechanical and advisory: it lists every scope-overlapping approved ruling
  and never blocks.
- Opening an engineering patch isn't a signature, and queuing has no web form: queuing is an
  operator ceremony with a step-up attestation.
- A custom synchronous assistant's 60 s deadline is checked before each model request and can't
  interrupt a call already waiting; the proxy adapters carry their own deadlines.
- Temporal must be a dedicated installation. NetworkPolicy needs an enforcing CNI; the tests
  establish the local Cilium profile only.
