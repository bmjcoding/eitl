# EITL

EITL is a reference implementation of the **Expert-in-the-Loop (EITL) Lifecycle
Specification** (draft v0.1). EITL turns a domain expert's judgment about an AI system's
output into a reviewed, tested, revertible change to that system. The core rule: a
ruling ships only after a second expert validates it against frozen evidence.

This repository has the spec's five build steps, durable execution on Temporal, engineering
patches, the triage artifacts that aren't rulings, and the web service with sign-in and
step-up signing.
Everything runs on one machine against a synthetic target with fake data. A local bare
git repository stands in for source control and a local coordinator for the target's
deploys. No model is called: the target's model, the reviewer judge and the session
assistant's model are fakes behind the `ModelProvider` interface.

## What's built

### Step 1: lifecycle core (`src/eitl/`)

A pure library with no I/O beyond its SQLite store.

| Module | What it is |
|---|---|
| `lifecycle.yaml` | The spec's normative transition file, verbatim. It's the test oracle. |
| `lifecycle.py` | A strict loader for exactly that file's shape. It refuses duplicate keys, tabs and anything else ambiguous. |
| `schema.py` | Profiles, the ruling schema, and approval subject manifests. Shape is checked on every write; readiness is checked before a ruling can leave draft. |
| `canonical.py` | Canonical JSON and `sha256:` digests. `approval_subject_id = sha256(canonical_json(manifest))`. |
| `register.py` | The register: rulings, versions, subjects, signatures and transitions; from step 4 also golden governance, release candidates and main's head. |
| `identity.py` | The identity adapter interface plus a local development adapter. Comparisons use the resolved *person*, never the login. An adapter reporting groups gets its roles from the profile's governed `access` bindings. The signing policy: by default a signature needs a sign-in attestation (see the web service); `DEVELOPMENT_SIGNING`, for local tools and tests, must be named. |
| `gates.py` | Evidence gates. The register asks and the evidence layer (step 3) answers. Only `pass` proceeds. |

The register is insert-only, and its rules live in the database file as triggers, so
they hold for any SQL connection, including hand-typed SQL:

- **No row is ever updated, deleted or replaced.** `UPDATE` and `DELETE` are refused,
  and so is any insert that collides with an existing key. That catches
  `INSERT OR REPLACE` and upserts before SQLite could delete the old row.
- **The oracle tables are sealed.** `lifecycle_edges` (from `lifecycle.yaml`) and
  `command_edges` (which command may make each move) are written once at creation, then
  sealed. Every open checks the whole schema, the triggers and both tables against the
  code and the packaged `lifecycle.yaml`; anything altered refuses to open.
- **Transitions are checked against the current ruling.** A transition must be a
  lifecycle edge, made by its own command, from the ruling's current state, on its
  current subject. An expert's decision (propose, validate, reject, revise, dispute,
  lead approve or return, expedite) also needs that expert's signature, given on that
  subject in that same state.
- **Signatures and versions are bound to the current subject.** A signature is given
  on the current subject, in the current state, and a validator or lead approval never
  comes from the author. A new version starts only in draft, takes the next number,
  and carries a subject whose manifest names that exact ruling, version and author.
  Changed content therefore always means back to draft and fresh signatures.
- **Reads re-verify the hash chain.** On every read, the subject id must be the hash
  of the stored manifest bytes, and the manifest must name the hash of the stored
  content bytes. Anything else fails closed, including on signing paths.

Every command runs in one `BEGIN IMMEDIATE` transaction. The subject id, the request id
and the gates are checked in the same transaction that writes the signature and the
transition.

**An approval row is a record, not authority.** One verifier (`Register._verify`)
counts ruling signatures, founding adoption, membership changes, revision and engineering
sign-offs, artifact signatures, release reviews, tripwire clearances, adjudications,
invariant decisions and engineering queue decisions. Every signed row carries an
HMAC-SHA256 receipt issued only after the command's checks and authentication. The
receipt binds its sequence and row/request identities, kind, exact reference or subject,
ruling and epoch where applicable, canonical person, capacity, decision, reason, time,
roles verified at signing, authentication audit, exact profile version, command intent
and key id. Sorted, finite UTF-8 JSON preserves fractional authentication dates.
Comparison is constant-time. The key never enters SQLite, evidence or Temporal history.

The verifier also requires the capacity's role in the sealed signing-time snapshot,
the allowed decision and a surviving canonical identity mapping. Sign-in approvals
require the consumed attestation audit and the same `(issuer, subject) -> person`
mapping in the people table; changing a browser's current groups cannot rewrite an
old approval. Local adapters additionally require the person still holds the role,
preserving local role revocation. A later promotion cannot authorize an unsigned row
or supply a role missing when it was signed. The author, distinct-person and quorum
rules still apply. Only verified rows consume a once or quorum slot. Signed request-id replay checks
require a sealed, authenticated receipt; unsigned host grades have a separate replay namespace.
An ordinary SQL INSERT naming even the
real lead, or copying a consumed authentication,
counts for nothing. Audit reads retain such rows (`Signature.verified` distinguishes
them); document approval lists and all approval consumers count verified receipts.
A ruling's transition history remains an audit of state changes, but shipping, joins,
expedite and session consumers require every signed move since draft to rest on
verified signatures (`_ruling_unverified`). Shape and append-only triggers still apply
to every connection; once checks for adjudications and invariants use the verifier.
Release events preserve historical status; membership governance still needs both
verified proposer and validator approvals. Merge rechecks the approvals for each
included membership change and exact answer-key correction manifest. A passing build,
full run or final release review cannot replace an item's missing approval.
An artifact's confirmation is spent only by its verified author signature, including
a golden correction's author before validation. Retrying its creation uses that sealed
author receipt to return the same result; a changed intent or signer is refused.
Unsigned artifact records and general workflow receipt-cache rows reserve neither
its confirmation nor its signing request id.

**Approval seal configuration and lifecycle.** `Register(seals=SealKeys(active, keys))`
takes one active signing key id and a set of retained verification keys. Values are
private raw bytes of at least 32 bytes, held only in memory. With no configured keys,
a register counts no approvals and refuses to sign; there is no default key. Deliver
keys as private files outside the repository and database, with access restricted to
the service operator. `eitl.seals.load(path)` reads a TOML configuration:

```toml
active = "current"
[keys]
current = "/run/secrets/approval-current"
previous = "/run/secrets/approval-previous"
```

Key files contain raw bytes (no whitespace trimming or base64 decoding). Keep the same
configuration available to the web service and Temporal worker's Activities:
`Activities(..., seals=keys, identities=identities)`. Activities forward it to every
register they open; keys are never workflow arguments or results. The worker's admission
reader needs no keys because it checks request shape and provenance, never approval.
The web service file names `seal_keys_file = "approval-keys.toml"`; its factory is
`open_register(identities, signing, seals)` and must pass all three to `Register`.
Startup refuses absent keys or a factory using different keys or signing policy.

Rotate by deploying the new key to every reader's verification set first, then switching
the active id, retaining old keys for as long as their approvals must count. Never reuse
an id for different bytes. Removing an old verification key makes its receipts stop
counting; losing keys loses the ability to verify those approvals. Back up the key
configuration separately under the same access controls; do not re-seal database rows
or silently accept old unsealed approvals. Registers made under the earlier schema
must be recreated (none are deployed); real approvals must be made again by their signers.
An HMAC proves issuance by the trusted service, not independent public authorship.
Compromise of the service/key files or modification of application code is outside this
boundary; ordinary SQL INSERTs with all triggers installed are inside it.

Local tools and tests can explicitly select `DEVELOPMENT_SEAL` together with
`DEVELOPMENT_SIGNING` and `development=True`. Its public bytes are reserved and refused
by `SealKeys` under every key id, so accidentally configuring them as a real key cannot
make development receipts count. Development seals count only in that explicit mode.
The web service also needs its own `development = true` and matching explicit key
configuration to permit development wiring; that switch never selects either policy.

### Step 2: synthetic target and plugin (`examples/refunds/`, plus core interfaces)

| Piece | What it is |
|---|---|
| `rules/refunds.toml`, `prompts/classify.md` | The target's behaviour: first-match rules, plus a classification prompt that fences off the customer's text. |
| `refunds/agent.py` | One model call to classify, then the rules decide. Unparseable model output goes to a person. |
| `src/eitl/providers.py` | The `ModelProvider` interface; a request may offer tools and carry the conversation, and a response may ask for tool calls, which the provider never runs. `refunds/fake_model.py` is a deterministic keyword model. |
| `cases/`, `expected/`, `config/eitl/` | 50 fake cases in two strata of 25 (EU subscriptions and US hardware), the answer key, golden membership (unadopted) and the profile. They're generated by `scripts/make_cases.py`, which is seeded and reproducible. |
| `refunds/invariants.py` | Three named invariants, each checked over every case, a boundary grid, and *every category the model could return*. |
| `src/eitl/execution.py` | The `Executor` interface (per-run mode) and `LocalExecutor`, a development stub: a scrubbed subprocess per attempt, read-only inputs, every write captured, each run key run at most once, and no payloads kept. |
| `refunds/plugin.py` | The plugin. It implements the spec's operations table: `describe`, `get_case`, `grant_full_case`/`get_full_case`, `check`, `submit_run`, `get_operation`, `cancel`, `grade` and `get_golden`, plus `get_artifacts` (step 5): the files its profile's patch allowlist covers, read only, never case data. It reads its source only as single-linked regular files beneath the target root: the root itself is opened without following a link and must be a real directory (the trust boundary), every path is walked from its descriptor with `O_NOFOLLOW`, and each open file must be regular with exactly one link. A symlinked file, directory or root, or a hard link, is refused (`SourceRefused`), so no allowlisted name can stand for a file elsewhere. |
| `refunds/check_main.py`, `refunds/attempt.py` | The two entry points that run inside the sandbox. They import only the staged, checked tree. |
| `src/eitl/plugin.py`, `src/eitl/conformance.py` | The plugin protocol and the conformance kit. See below. |

**What a check binds.** A target version is a content-addressed tree. It holds
everything that executes as well as the data: the target's code, the provider module
it imports, the rules and the prompt. Checks and attempts both run in the sandbox from
a staged copy of the stored tree, never from files on the host. Check evidence records
`execution = {tree, runtime, config, model route}` and its `execution_digest`, where
`config` is the deployment's `ExecutionConfig`: the interpreter argv inside the runtime
(never this host's `sys.executable`), the runtime image, and the exact public and
private egress allowlists every request carries (empty for refunds). A run is refused
(`stale_check`) if the runtime, configuration or model route no longer match, and queued
work is never executed under a different context. Changing any byte of code, rules or prompt
is a new tree, which needs its own check. A ruling's `evidence.candidate_manifest`
should carry that `execution_digest`, so approvals bind it through the subject.

**The conformance kit.**
- Every sensitive field of every fixture gets its own random canary.
- The kit proves each one was planted by reading it back through an authorised grant.
- One recorder wraps every plugin operation, so every return value is scanned: views,
  tokens, evidence, every polling response, grades, golden reads and cleanup reports.
  So is every error message. The only exemption is the authorised full-case payload.
- Views are checked before runs, after grading and after cancelling, as an expert and
  as a non-expert.
- Log records are captured where every logger handles them, whatever its handlers or
  propagation, along with stdout and stderr and any further sinks the harness declares
  (`sinks()`, for log files or trace exporters).
- Source ingestion, through the harness's optional `source_variant(kind, canary)`: inside its
  capture the kit builds the real plugin over a regular source and over sources whose prompt
  file, prompt directory or root is a symlink, or whose prompt file is a hard link, each to
  protected text holding a canary. The regular one must be read; each link variant must be
  refused with `SourceRefused` (any other exception is a crash, not a refusal); the canaries
  are scanned like the rest. Without the hook, ingestion is reported untested, never passed.
- Nine deliberately leaky plugins and a partly-planting harness are kept as negative
  tests.

Fixture data is fake throughout. Names are `Test Customer NNN` and emails are on
`example.test`.

### Step 3: evidence (`src/eitl/evidence.py`, `evaluation.py`, `ledger.py`, `effects.py`)

| Piece | What it is |
|---|---|
| Evaluation policy | In the profile (`[evaluation]` in `profile.toml`): criteria with id, role, definition, evidence, scope, acceptance, repeats and coverage. Naming `k_rule = "eitl-v0.1"` ratifies the spec's rule; its thresholds are constants in `evidence.py`. A required criterion whose definition is `pending` can't establish readiness. |
| Classification | `classify()`: k = 1 only after three identical baseline repeats, which support (never prove) determinism; otherwise k = 5 per arm, a difference of 3 classifies, a difference of at most 1 with both arms at 4+ or 1- is unchanged; otherwise both arms extend to k = 10 (4 classifies; at most 1 with 9+ or 1- is unchanged); otherwise undecided. An attempt that errored, timed out or was lost counts neither way, and each distinct execution (operation, case, repeat, criterion) counts once: a repeated reference or a regrade never adds a repeat. |
| Baselines and arms | Records whose id is the digest of the reference execution, every attempt and its inputs digest, the expected-answer revisions, the grader, the evaluation policy, and the effects that submitted its operations (found in the ledger, not supplied), so different grading criteria never share an id. Each operation appears once, graded once. A completed, compatible baseline is reused only while every effect behind it is settled. |
| Noise floor | The reference against itself (`NoiseFloor`). A criterion that classifies anything but unchanged or undecided against itself is unstable: it can still block (a regression stays a regression) but never establishes anything. The fake model has a seeded nondeterministic mode (`fake-noisy`) for this. |
| Reviewer | An LLM judge behind `ModelProvider` labels each regressed case intended, real or cannot_judge, citing the delta, the expected answer's lineage and the ruling's scope. Labels stay withheld until a passing evaluation (zero real-called-intended, no missing labels) is bound to its model, prompt and version. |
| Signing away and golden rewrites | People's decisions about evidence are register commands: an expert adjudicates only a cannot_judge label; the ruling's author, then a different expert, sign a proposed revision manifest for exactly one case, covering every criterion that regressed there. The register derives what the signature authorises from the manifest's own evaluation (same ruling, both arms, the expected answer graded against, the complete regressed criterion set, and the label from that evaluation's reviewer record or an adjudication in it), never from a reference the manifest supplies. The plugin then materialises exactly that revision, only with both signatures, as a new answer-key tree (digest-addressed, refused on changed bytes or an incomplete answer); both arms are regraded from retained artifacts, and the regrade derives which expected answers changed and refuses any not signed for this evaluation; pinning the result is a new subject, back in draft. A `real` regression can't be signed away. Reverting the revision's tree change makes the case grade against its old expected value. |
| Cached tiers | Always full: a request for `cached` runs every attempt and records "reuse unavailable: dependencies not demonstrated". |
| `EvidenceGate` | Replaces `NoEvidence`. It resolves every id a subject pins, recomputes classification from the grading records over the whole required plan (non-stale golden cases plus the triggering case, times every required criterion), and passes only when the triggering case improves, nothing required regresses or is undecided, the check and every invariant pass, every expected answer that differs from the base's answer key is a revision signed for this comparison (same ruling, same two checks) and materialised in the key used. The base is the reference check's own tree, which the candidate check must share; the evaluation's declared base, golden ref and regrade link are never the authority. Gradings against any other answer key are a regrade, whatever the evaluation says, and their original answers come from the same operations' gradings against the base, and a tripped tripwire has the expert lead's clearance (the expedited route refuses a trip outright). Missing, expired, duplicated or inconsistent evidence, and any started or unknown effect behind the evaluation or either arm (including a reused baseline's), is undecided. |
| Tripwire | The largest change in any outcome's share between the arms, with every case matched in both arms weighing the same however many repeats it ran: the denominator is the number of matched cases. Past `tripwire_max_shift_pct` of the profile's `tripwire_outcome` field, it trips; with nothing to compare, it trips too. A review trigger, not an acceptance gate. |

### Durable execution (`src/eitl/durable/`, optional)

Temporal runs the long work; the register still owns every decision. `ApprovalRun`
does check, baseline (reused if compatible), candidate dry run, grading,
classification, extension of undecided cases to k = 5 then 10, reviewer labels and the
evaluation record. `NoiseFloor` runs the reference twice. Install with
`uv sync --group temporal` (`temporalio==1.34.0`, hash-locked); the core never imports it.

**What "exactly once" means here.** It is a property of a sender and a receiver
together, never of Temporal alone. Temporal records each workflow decision once, but
activities are at least once: a retry can start while an earlier attempt is still
running, and a crash after the effect looks like a timeout.

- Every external effect goes through `perform_effect` with the key
  `"eitl-" + sha256(canonical_json({ns, workflow_id, activity_id}))[:40]`. The
  workflow id is the digest of the canonical request and the activity id names the
  occurrence (`check/candidate`, `submit/baseline/0`; attempts are
  `attempt/<case>/<repeat>` under their submission). Run ids and attempt numbers are
  not in it, so the key survives retries, restarts, overlapping attempts and resets.
- Before any cached return or dispatch, the ledger compares the stored intent (kind,
  target, request digest) in one transaction. A changed request under a known key is
  refused, and the original stands.
- **A receiver that keeps a durable receipt per key** (the plugin's `submit_run` and
  `check`) gets **exactly once**: a retry returns the original result.
- **Any other receiver** gets **at most once plus `unknown`**: once `started` is
  recorded, the key is never dispatched again, and a lost answer becomes `unknown`,
  loud, blocking everything that depends on it. Refusing a second dispatch does not
  stop a sender that is already past its claim. Only proof that its authority ended
  does, so an unknown resolves as `not_performed` only with that proof (a credential
  expired, a deadline passed and the run is gone) plus a negative read-back, both from
  the effect's own recorded receiver, and the ledger keeps that proof bound to the
  target, key and request digest. It resolves as `performed` with a late result, or a
  positive read-back that passes the same result check `perform` applies. A person
  saying "nothing happened" is not a resolution.
- **The ledger is in the register,** insert-only like every other table, with the
  event order (`started` then `succeeded`, `failed` or `unknown`, then `resolved`)
  enforced by a trigger and covered by the open-time schema check. Register commands
  from workflows carry receipts: the change and its result commit in one transaction.
- **Unknowns are written by someone alive:** the workflow's own failure path, and a
  reconcile sweep at worker start, every 60 s, and before every start. It marks unknown
  any started effect whose deadline passed, whose workflow is closed or missing, or
  whose activity is no longer pending; it brings planned attempts up to date from the
  plugin's durable receipts whether or not anything is driving them, and marks one
  still claimed when its workflow has closed unknown. A submission whose answer was
  lost is recovered by asking the plugin again under the same key and request (the
  ledger keeps the allowlisted request DTO): its receipt returns the original
  operation, whose attempts then settle; a grant's issuance past its
  deadline is unknown. Nothing is ever inferred not performed from absence. The sweep
  is supervised: a transient failure is retried next interval, and three in a row stop
  the worker so its supervisor restarts it.
- **One request holds a scope at a time.** Before its workflow starts, the request is
  checked field by field (ids, digests, enums) and against its ruling, then reserved in
  the register (a trigger keeps one live reservation per scope for any connection), with
  what it takes to start it. The same request attaches; a different one is refused until
  the first was seen closed and every one of its effects has settled; a request that ran
  is never started again. A workflow that can't be found is never treated as closed: the
  next sweep or duplicate starts it, or attaches to it, under the same id. Every
  dispatch checks the reservation and the predecessors again, in the claim's own
  transaction.
- **Every planned attempt is an effect in the register:** the submission registers one
  intent per attempt after claiming its own key and before asking the plugin to queue
  anything, then each is reconciled from the plugin's attempt receipts. A definite
  refusal settles them as never dispatched; an ambiguous failure leaves them blocking. The plugin claims each attempt durably and atomically before it runs
  and keeps its receipt in the same transaction as its result. After a restart, a
  claim without a receipt is `unknown`, never rerun, and never counts for approval. A
  full-case grant goes through the same ledger outside Temporal, at most once, and its
  token never reaches the register.
- **History stays boring:** activity inputs and outputs are typed DTOs (each field
  a digest, id, name, enum, count or declared pattern); every activity's whole body is
  inside one sanitising boundary that lets out only fixed codes, with no cause, context
  or details; cancellation stays cancellation; stack traces are dropped by the data
  converter; the worker identifies as `eitl`, not as a host. Requests are checked
  field by field, and against their ruling, before anything starts.
- **The plugin exports only what it can vouch for:** a graded value only if the
  target's own rules allow it, and model metadata (provider, model, transport, route)
  only if it is exactly the route the plugin was configured with; anything else is
  exported as `invalid_output`, with the raw value kept in the plugin's captured files.

### Step 4: golden governance and shipping (`golden.py`, `release.py`, `git.py`, `deploy.py`)

The register decides; source control and the deploy coordinator follow. Nothing
here trusts a list or a claim a caller supplies: what goes into a release, what a
commit is (its tree ref and membership), what a full run compared, and what an expedite
deploys are all derived from records or through the configured source-control
boundary.

| Piece | What it is |
|---|---|
| Golden membership (`golden.py`) | `config/eitl/golden.toml` in the target's repo: version, current policy stamp, and per case its strata, policy stamp, stale flag and origin. References only. The plugin reads it at a ref and has no operation that writes it; it changes only by a commit the release builder makes. |
| Founding adoption | Three distinct people (by canonical person, so a second login is the same person), one of them the expert lead, sign one membership, once per profile. With fewer, or no lead, it never activates. A person counts once (the verifier), and a row naming someone without the role counts for nothing. |
| Membership changes | Add, retire or re-stamp one case: proposed by one expert, validated by a different one; it is approved only when both count (the verifier). The register computes the resulting membership itself. An approved change is a commit in the next release; dropping it withdraws it. |
| Joins | An approved ruling's triggering case joins the membership in that ruling's own commit; the join is recorded when the release base is derived (and kept), bound to the approving subject and version, and governs only while exactly that approval stands (the ruling approved on that subject, its signatures counted), through build and merge; a changed subject's old join never governs again. So a patch run on a base above the ruling can queue before the cutoff. A join is never queued on its own. The register refuses a commit that changes the membership in any other way. |
| Governance at the gate | Every evaluation pins the membership it was planned from. The gate passes only if it is the founding membership or reached from it by governed changes and joins, and it derives the plan and staleness from it. A membership edited by hand in the repository never activates. |
| Staleness | A case flagged stale, or whose policy stamp isn't the membership's current policy, is excluded and listed and never counts toward coverage. A monthly Temporal Schedule (`schedule_staleness`, weekdays among the 1st to 3rd, so its first firing is the first business day) delivers the stale cases of main's membership to the lead's queue (`staleness_queue`); it is delivered once per profile per month (a receipt), so later firings that month, even after main's membership changed, get the first delivery. Re-stamping or retiring is a two-person change. |
| Invariant proposals (EITL-17) | Every approved ruling (validated, or approved by the lead from a dispute) files a pending invariant proposal in the same transaction; the expert lead accepts its bright lines (a numeric limit, a never, an always) or declines it, once. Whether a statement draws a bright line is the lead's judgment, not a pattern's. |
| Conformance at registration | `add_profile` refuses a profile without its plugin's passing conformance report, at this platform's protocol version, for that profile and version. |
| Release candidate | At the cutoff, `eitl/<profile>/<iso-week>`: one deterministic commit per validated ruling, approved membership change, queued engineering patch or validated golden answer key correction (see below), in approval order, on the register's main. The register is configured with a source-control boundary (`GitShipping`) that builds each commit it asks for; a builder can only name a commit, and the commit's tree ref and membership are derived through the plugin, never claimed. A ruling is included only if its evidence base is exactly the tree below it (main plus everything stacked before it), so a ruling evaluated elsewhere is skipped, listed and rolled with its dry runs marked for rebase. Disputed rulings are skipped and listed. Commit messages carry the ruling id and statement; the PR lists each ruling's statement, scope, approvals and dry-run numbers. `release_base` runs the same walk and discards it, giving the base a new dry run must start from. |
| Drop and merge (EITL-29) | A drop takes the commit and everything stacked above it out of the candidate: rulings return to draft (their base changed), changes return to the queue; the head is the commit below. Merge needs the latest full run to be of exactly the current head and to pass (checked from its own records), the expert lead's final review binding the head, every included subject, the run and the value report, main unmoved since the build, and every ruling's evidence still passing. |
| Release full run and value report | The head against the release reference, both graded against the head's answer key over its governed membership. The run names only the head it ran: its reference is the candidate's main and its membership the head's, derived from the candidate, so a run of the head against itself, or over an older membership, never passes. The report gives per-criterion and per-group results with denominators (groups under 15 cases are diagnostic only), matched resource use (unavailable shown as `unavailable`, never 0; nothing reports cost or retries yet), which claims the evidence supports, and each ruling's own effect against its own base, never summed. |
| Source control (`git.py`, `release.py`) | A bare repository **the platform creates and is the only writer of**; its local configuration and reflog are trusted only on that basis. Git runs with plumbing, no global or system configuration, `core.hooksPath` pinned off on the command line (so no hook runs whatever a local or included config names), a fixed identity and date. Moving a ref is a compare-and-swap with no receipt, so it is at most once plus `unknown`. Every move, from a workflow or a person, is reserved by `Register.ref_move` in one `git/<profile>/<ref>` scope, carrying the register's decision as it is in that same transaction; drop, merge, expedite completion and revert are refused while a move of their ref is in flight. The effect's key is the reflog reason, and a lost answer is read back by it. **The writer fence is the repository's move lock**: every move takes an `flock` on a file in the repository before its effect is claimed and holds it until git exits, and git inherits it, so a git that outlives a dead worker still holds it. Because nothing dispatches a key once it is unknown, a resolver that acquires the lock proves no sender of that key is mid-move, and only then does a negative read-back settle it `not_performed`. A paused sender holds the lock, so it keeps blocking; when it resumes, its move lands and resolves `performed`. **This assumes one host**: every sender and resolver runs where the repository's disk is local. The reconcile sweep never treats these moves (or any `outside-temporal/...` reservation) as Temporal work: they are reconciled through their effects, and released once settled or, if nothing was ever claimed, after a move's deadline. Only `main` and `eitl/<profile>/<week>` branches and PRs move. |
| Deploys (`deploy.py`) | A local drain-and-switch coordinator owns which build serves a profile: one command at a time per profile, held through the caller's failure; a receipt per command; a command whose from-build isn't the build it serves is refused; each calling thread has its own SQLite connection, as separate processes would; runs only on known workers of the profile; each report is counted, timestamped and published in one transaction with admission; a switch only after, in the same transaction, every known worker has reported since the drain began and recently with nothing in flight and no admitted run is still open; a stale or missing report keeps it waiting; a drain timeout blocks and cancels nothing; every run is stamped with the build and ruleset it started on. The platform's `CoordinatorDeploy` is exactly once (the coordinator keeps receipts); an unknown deploy blocks the next in `deploy/<profile>`. A blocked drain an operator released reads back as `released`, so it settles without claiming a switch; a command the coordinator never saw stays unknown. |
| Expedited path (EITL-30) | Author and validator mark it (the gate runs then, as the lifecycle says); right before the deploy the expedited gate runs again: check and invariants, no golden regression, nothing required undecided, the tripwire not tripped even if the lead cleared it, and the ruling's base is main as it is (it ships alone). Failing returns it to validated. Passing fixes one plan, the command's receipt: this subject, on this main, as exactly this build and ruleset, replacing exactly the build the coordinator served when it was planned (a retry gets that plan, never one refreshed to a later serving build). The deploy is authorized again in the transaction that claims its command (still expedited, main unchanged and not moving, the gate passing), and the coordinator refuses it if it no longer serves that from-build. From plan to completion main is fenced: no other expedite, merge or revert. Only a switched deploy of the plan completes it; the completion is receipted, so a retried one returns its result. |
| Rollback | The same drained deploy of the prior build, then a commit on main that undoes the ruling's commit path by path; the ruling is reverted and its golden rewrites drop out of the active set. |

On Temporal, `ReleaseCandidate` (`eitl/release/<profile>/<iso-week>`) builds, moves
the branch, opens the PR and does the full run; with a head it only reruns the full run
(after a drop); its branch and PR moves go through the same reserved path as people's.
`Deploy` and `Expedite` run in the `deploy/<profile>` scope. A Schedule (`schedule_cutoff`)
fires `Cutoff`, which starts that week's `ReleaseCandidate` under its own id; a second
firing attaches. Another (`schedule_staleness`) fires `StalenessQueue` monthly. People's
merge, drop and review stay register commands.

### Attempts on the Blacksand substrate (`src/eitl/blacksand.py`)

`BlacksandExecutor` runs each check and attempt as one `blacksand k8s run --agent
command` call, keyed by the attempt's run key, and trusts a run's record only when it
matches the immutable claim, the request and itself, and the run is provably quiescent
(cleanup verified, nothing left). The plugin records each attempt's full run request
before dispatching it. A lost answer is read back with exactly that request through
`read_receipt`, which sends `k8s run --replay-only`. Ordinary `run` remains dispatch;
a budget or a completed status cannot make it a safe read. Receipt-only reads never
claim or launch, even if a receipt disappears, and never fall back against an older CLI. Read back by the dispatcher while its claim's
lease is unexpired, it is the attempt's receipt. The lease is the request's timeout plus
the executor's runner allowance; once it passes, the attempt reads as unknown to everyone,
so a result after that, delivered or read back, is a late result appended to the unknown
attempt (as is anything `recover_attempts` reads back later). A late result never counts
and never changes pinned evidence. The reconcile sweep commits its own bookkeeping first,
then reads back a bounded number of lost checks and attempts per sweep (short deadlines,
backing off, most overdue first, all of it within the sweep's time budget); admission and
worker start read none. The plugin's store is checked against its expected schema on every
open, and its attempt history can't be replaced row by row.

**After a worker crash or cancellation, an attempt waits out its lease.** A claim lasts
the request's timeout plus the executor's runner allowance: 60 s + 1800 s + 300 s, about
**36 minutes** on Blacksand. Until it ends, nobody else may decide the attempt's outcome,
so an attempt whose worker died is neither retried nor recovered for that long, even if
its runner finished. After it, the attempt is unknown, and its receipt is read back as a
late result that never counts. (The dispatcher itself reads its receipt back at once when
only its answer was lost.)

**Keyed checks retain their original execution.** Before dispatch, one durable owner
stores the caller digest, base/patch/candidate metadata, execution binding and full
request with blob references under `check/<original key>`. Retries only read; nobody
takes over dispatch, even after a crash before the runner was called. Final check
record and receipt reference commit together. Invalid patches commit a negative
result without a sandbox. Recovery parses the original bytes and configuration;
missing or malformed outputs never pass. A quiescent execution failure is a failed
check, while missing, incomplete or mismatched receipts stay unknown. Checks share
the attempt sweep's limit of 8, 30-second budget, due-time ordering and backoff.
A late check resolves its original platform effect, including after its workflow
closed without submitting attempts. It never restarts that workflow or changes
pinned evidence. Check activities have finite 40-minute execution and 45-minute
overall limits, covering the runner's maximum and receipt reads; other effect
limits and all activity identities remain unchanged. Attempt containment stays
attempt-specific.

**Plugin stores aren't migrated.** The refunds plugin's store records its schema version
(SQLite's `user_version`, currently 3). A store made by an earlier version, or one this version doesn't
know, refuses to open (`outdated_store`: "this store was made by an earlier version and
isn't migrated; recreate it"); a store of this version whose schema was altered refuses
as `corrupt_store`. Nothing is deployed yet, and the register refuses older schemas the
same way, so an upgrade means recreating the store.

**Sealed lost attempts are contained.** An unknown attempt whose claim is exactly the
recorded request (`request_sha256 == substrate_request_digest(recorded)`) and whose
request granted no egress is `contained`: it never counts, but stops
blocking successors. `LocalExecutor` attempts are never contained: it keeps no receipts
and has no network policy.

Configuration for this substrate: `ExecutionConfig(interpreter=RUNTIME_PYTHON,
image=RUNTIME_IMAGE)`. `RUNTIME_IMAGE` is the official `python:3.14-slim-trixie` index,
pinned by digest (Python 3.14.10, with the `sh`, `cat` and GNU `tar` the substrate's
steps need); `BlacksandExecutor` uses it when a request names no image.

**Operator notes.**

- **The runner is operator-side only.** The executor runs on the operator's runner, a
  process outside the cluster holding the operator's kubeconfig. EITL's own Pod has no
  Kubernetes authority and never runs it.
- **Provision once.** Run `blacksand k8s setup --receipts DIR` once on that runner, on a
  durable local disk, and give the executor the same `DIR`.
- **One runner and one receipts root per cluster.** The receipts root is the only
  record of which keys ran; two runners (or two roots) against one cluster could each
  claim the same key.
- **Cluster identity.** The runner's `KUBECONFIG` (and `BLACKSAND_KUBECTL`) choose the
  cluster, and a record names only the node, not the cluster. Keep each receipts root
  bound to one cluster: never point a root at another kubeconfig or context.
- **Receipts are never deleted.** They grow by one directory per attempt plus its
  captured files. Recovery depends on them: a deleted completed receipt loses its
  result and remains unknown; receipt-only reads cannot launch it again.
- **A root without `READY` is ambiguity, not absence.** An unmounted or unprovisioned
  root can't show a key unclaimed, so `launched()` answers yes and the attempt is
  `unknown`.
- **Nothing says a claimed run has stopped.** A paused `k8s run` can resume after its
  deadline and only then create its Sandbox, and the runner can't fence it, so a claimed
  attempt with no record stays `unknown`. Only containment with a matching sealed no-egress claim lets successors
  proceed past it.

### Step 5: sessions and the session assistant (`sessions.py`, `assistant.py`, the register)

A session is anchored to one case, one field and one expert, and lives in the register:
a `sessions` row and its insert-only `turns`, covered by the same append-only triggers
and open-time schema check as every other table. Sessions aren't Temporal workflows: they
are request and response over that store, and there is no long-lived workspace.

| Piece | What it is |
|---|---|
| Opening (EITL-01, 02) | `open_session(profile, case, field, run=...)`: refused with no case, a case the profile's plugin doesn't hold (another profile's included), a field the profile doesn't grade, a redacted view that doesn't show every scope dimension the profile declares, or a person who isn't an expert in the profile. Everything the session starts from is derived through the profile's plugin and the register, never supplied: the candidate base (main, the open release candidate and the validated changes that would stack on it, by the build's own walk; with no source control configured, the plugin's source tree), and the start trace, turn 1: the redacted view, this expert's own verdicts on the case in that run, and the approved rulings (validated, in a candidate, expedited or merged) whose scope covers it. |
| Verdicts | `record_verdict(..., run=...)`: an expert's grade of one field of a case in one run of the target, right or wrong, as the host review tool reports it; a register decision. A session loads only its run's. |
| One expert (EITL-04) | Only the expert who opened a session acts in it (a second login of the same person is that person). Any expert in the profile may read it, as a validator reads the author's transcript. Another expert opens their own. |
| The transcript (EITL-05) | Messages, tool calls, triage, restatements, confirmations and draft patches are turns, in order, each a command with a receipt (the assistant's are keyed by the turn number they take, so a retry is the same request), at most 256 KiB each. The workspace is rebuilt on every request from the base's artifacts (the plugin's `get_artifacts`) and the stored draft, so a killed process loses nothing that was stored. |
| Triage (EITL-06, 07) | `classify(verdict, cause)` in the profile's vocabulary (`[triage]` in `profile.toml`: fields, verdicts, causes, routing). Every routing rule is evaluated; identical routes (artifact and patch kinds) coalesce. One route resolves; none, or several, is `clarification_required` and creates nothing: the expert reclassifies or picks one of the candidate routes (`resolve_route`). **One policy for every writer:** registering a profile writes what its routing gives every classification (`triage_routes`, by the same function `classify` uses), and a trigger refuses any stored triage that isn't exactly that (words, matching rules, candidate routes, and a route picked only right after the clarification it answers). No route row is trusted on its own: every register open and every registration (also of a profile whose document is already there) recomputes the whole table from the profile documents and refuses any missing, extra or different row; `confirm` and the version boundary re-derive the triage from the profile again. The same classification twice changes nothing. The refunds routing has a deliberate overlap: an extraction error may be the classification prompt's or intake's. |
| Confirmation before code (EITL-08) | The assistant (or the expert, drafting by hand) restates the ruling (one line, at most 500 characters, ending in a full stop, question or exclamation mark); `confirm(restatement=n)` is the expert's explicit yes to exactly the latest restatement they saw, made after the triage in force (triage < restatement < confirmation, also for any writer). **A draft patch comes only after that yes**, while it is current (no triage or restatement since), and only of the confirmed route's kinds, inside the allowlist, against the base; a new triage or restatement supersedes the yes and every draft after it, so an old draft never carries into a new route; the command's result reports it and a `superseded` turn names the yes and the drafts (still readable by id). The same restatement again is recorded as something said and takes nothing back; the same yes again returns the existing one. **Every ruling version stands on its author's current confirmation**: the register refuses, in one check for `create`, `edit`, `revise` and `draft_ruling` and again in a trigger, a version unless `confirmation_turn` is the current confirmation in the author's own session on its triggering case, of exactly its statement and triage (current: the latest triage, restatement or confirmation there, in code and SQL alike), and it carries at least one patch, every one of a kind its confirmed route allows. So no patch attaches without a yes before it, and every ruling records the verdict and cause it was triaged with. A changed statement needs a new yes; a validator's revision needs the reviser's own. |
| Conflict review (EITL-09) | The MVP form: derived by the register, conservative and advisory. Every approved ruling of the profile, validated and not yet shipped included, is checked; **every one whose scope overlaps the draft's is a possible conflict**, named with its state, statement, scope and the files it changes, whichever files those are (a rule and a prompt can contradict). The behaviour-defining artifacts at the session's base (the pinned candidate base, which already holds the validated changes that stack) are read through the plugin and listed with their digests: exactly what the review saw. Proposing needs the review in the ruling to be the register's current one (`review_conflicts` records it again). Findings inform; they never block. Whether a possible conflict is real is the expert's and the validator's call. |
| Full values (EITL-03) | `grant_full_case(session)` asks the plugin for a grant bound to the session's expert and case, at most once per request (the effect ledger); the token goes to the expert's screen and never enters the register, the transcript or the assistant. |
| The session assistant | `Assistant(provider, model).reply(register, session)`: a short tool-using loop through `ModelProvider`. Its tools (`read_file`, `search`, `edit_file`, `get_case_view`, `list_rulings_in_scope`) are pure functions in `sessions.py` over a snapshot of plain data (the start's redacted view, the rulings in scope, the base's artifacts, the stored draft), taking only text arguments (anything else is a recorded tool error). No tool holds a plugin, an executor, a file system or a socket, so it can't run, check or submit anything. It restates and waits for the yes before it edits; `edit_file` returns a draft against the base file's digest, and storing it is a register command. What the model says, a "yes" included, is text. **Bounded:** 12 tool calls and 256 KiB of recorded turns per reply, reads 200 lines at a time with lines cut at 300 characters, search stopping at 50 matches without splitting files, answers cut at 4,000 characters; a call whose arguments are over 140 KiB isn't run but recorded as a tool error, a tool output over 64 KiB is replaced by an error, and tool errors never echo a whole argument. The whole model request (system, tools, messages and their wrappers) fits 128 KiB: it always carries the start trace, the latest triage, restatement and confirmation and the expert's latest message, the newest other turns fill the rest, and which turns were left out is recorded as a `context` turn; if the pinned part can't fit, no model is asked and the reason is recorded. The register keeps the whole transcript. |

### Engineering patches and triage artifacts (the register, `evidence.py`, `release.py`)

**Engineering patches.** A model swap, a dependency bump or a refactor is an engineering patch:
opened by an engineer, not tied to a ruling, and never shipped without the expert lead having seen
every outcome it moves. It goes through the same evaluation, gate, release and deploy machinery as a
ruling, not a parallel path.

| Piece | What it is |
|---|---|
| Opening | `open_engineering_patch(profile, kind=model_swap / dependency_bump / refactor, summary=..., patches=[...])`, by an engineer only: `code` patches inside the profile's `engineering_allowlist`, never a path the experts' `patch_allowlist` covers (rules and prompts change only by ruling) and never `config/eitl/`. The refunds profile lets engineering change the agent, its model and the rule engine's code; the invariants, the check, the cases and the answer key are outside it. The plugin applies a `code` patch only on such a path. The same check (`_engineering_problems`: exactly its fields, a registered profile, an opener who is an engineer there now, code only, every path inside `engineering_allowlist` and outside the experts' allowlist and `config/eitl/`) runs again whenever the patch is queued, built or merged, and an insert trigger (`engineering_patches_are_code_inside_their_allowlist`) refuses, for any writer, a record that isn't code inside its allowlist (with SQL's looser glob; the opener's role is the register's check). Opening is authoring, like drafting a ruling, so it isn't a signature: what lets a patch ship is engineering's signed queuing and the lead's signed sign-offs. |
| The full run | `EngineeringRun` on Temporal (`start_engineering_run`; in-process in the tests): the release base against the patch on it, through the same arms as an approval run (a compatible completed baseline reused, undecided cases extended to k = 5, then 10) over every non-stale case of the base's governed membership, with the policy's repeats, both graded against the base's answer key, recorded as an `engineering_run`. The base is the release base: main plus whatever stacks below the patch, which is main itself when nothing does. |
| The engineering gate | `EvidenceGate` with `engineering`: the run's checks are of exactly that base and of exactly this patch on it (the patch digests the candidate check applied, not what the run says), the check and every invariant pass, nothing required regresses or is undecided on any non-stale golden case, nothing behind the run is started or unknown, and it hasn't expired. It shares the release full run's resolution of arms and its verdict. |
| Arms bound to their receipts | Every gate that reads arms (a ruling's evaluation, a release's full run, an engineering run) reads them through one resolver, `bound_arm`, never through their summaries: each operation an arm names was submitted through a recorded effect whose request names the arm's check and kind (baseline or dry run; a candidate's check is this comparison's own, and a reused baseline's is the passing check it really ran, which must be the same execution, and the baseline compatible as documented: its true cases, grader, answer key and this comparison's policy) and ran exactly the attempts that request planned; the arm's reference, attempts and source effects are exactly what those operations and submissions give; each operation is graded exactly once, from its own execution evidence. `record_arm` applies the same check when an arm is recorded. So the reference's executions relabelled as the candidate's (or main's as the head's) prove nothing about the candidate. |
| Moved outcomes | Derived by the register from the run's own arms, bound to their receipts, never supplied, over the base's governed plan and every case either arm attempted (never an arm's own case list): a case moved if, for any graded field, the share of its counted attempts giving each value differs between the arms (exactly: 4 in 5 and 1 in 5 is a move even though both arms saw both values; 3 of 3 and 1 of 1 is not), or either arm has nothing to show. One wrong answer turning into another moves it too. Each moved case is one manifest (`engineering_moves`) holding each arm's counts per value. The lead's list covers what the arms attempted; queuing, building and merging also count every planned case, so a planned case the run never ran is a move nobody can sign off. |
| The lead's sign-off | `sign_off_move(run, case, move_id=...)`: the expert lead, on the manifest they saw, one case per signature, once, and never on a patch they opened (a lead who is also an engineer). A trigger holds the shape for any writer: a single-case move manifest, the lead capacity, not the opener. **A decision row is a record, not an authority:** every consumer (queue, build, merge) counts a sign-off only through the verifier (described above): signed through the signing boundary, by that canonical person holding `expert_lead` in the profile, not the opener, approving in the lead's capacity. A row written by hand for someone else counts for nothing and blocks nobody; only a valid sign-off makes another one "twice". |
| Queue, build, drop, merge | `queue_engineering_patch(patch, run_id=...)`, by engineering, a signed decision: the run must be of this patch on the release base now, pass the engineering gate, and every moved case must be signed off. Queued, it stacks in approval order (its queue time) and enters the candidate as its own commit, which must be exactly the tree its run ran (the register derives the commit's tree and compares). The build and the merge each ask the gate and every sign-off again, so a patch queued around the command (by hand in the database, say) is skipped and listed, and a candidate holding one whose evidence has gone stale doesn't merge. A drop takes it out (and everything above it); it reads `withdrawn` until engineering queues it again with a run on the new base. A shipped patch reverts by commit, like a ruling: the revert undoes exactly what its commit changed against main as it is now, a three-way merge per file that keeps every later change and refuses (`revert_conflict`) when a later change touched the same lines. The PR lists each patch with its opener, its run and how many moved cases the lead signed off. |

**Triage artifacts other than rulings.** A session whose triage resolved to an answer key
correction, an engineering ticket or a recorded tolerance creates that artifact and only that one.
The assistant (or the expert) restates in one line what will be recorded, and the expert says yes;
restatement and confirmation work on every resolved route, and a draft patch only on a ruling's.
Each artifact stands on that yes, and the `artifacts_stand_on_a_confirmation` trigger holds it for
any writer: the author's current confirmation, in their own session on that case, field and run, of
exactly its statement and triage, resolved to exactly this artifact. It holds exactly its fields, each of
its type (a golden correction an old revision; every correction a complete expected answer in the
profile's graded fields, text values; any other field, a patch included, is refused), so no patch rides
along, and there is one artifact per yes. Creating one is its author's signature: a tolerance, a ticket
or a correction outside the golden set records an `artifact_signature` (a trigger holds that it is
the record's author, naming its kind), and is listed, or reads `recorded`, only while that signature
counts; a golden correction's author signs its revision manifest instead.

| Artifact | Route | What it is |
|---|---|---|
| Recorded tolerance | `both_defensible` | `record_tolerance(session)`: a register record, no patch, signed by its author; listed by `artifacts(profile, "tolerance")`. |
| Engineering ticket | `input_missing` (and, picked by the expert, an extraction error routed to intake) | `file_engineering_ticket(session)`: a register record for engineering, not a ruling, signed by its author; listed by `artifacts(profile, "engineering_ticket")`. |
| Answer key correction | `target_correct`, `stale_key` | `correct_answer_key(session, expected={...})`: the case's complete expected answer, and the revision it replaces (`expected_revision`, read from the plugin at the release base: an id and a hash). A case outside the golden membership of the release base: the author's signed record is all, with no patch. A golden case: a revision manifest (label `correction`), signed by its author now, and `validate_correction` by a different expert (by canonical person; the revision-signature trigger also checks the author is the correction's). Validated, it stacks like a membership change; its commit is the plugin's `materialise_revision` of exactly that manifest on the tree below it (refused if the key moved since: the build skips it), changing only the answer key; it shows as its own commit, drops (withdrawn) and reverts by commit: the plugin's `restore_revision` puts back only that case's line (refused if the case changed again since), so the case grades against its old expected value again and every other correction stays. |

### The web service and sign-in (`src/eitl/web/`, optional)

Server-rendered pages and a JSON API over the register's own commands and reads, with
OpenID Connect sign-in. It decides nothing about rulings: it signs people in, shows them
things, and passes what they did to the register with the subject or turn they were
shown. It is an optional dependency group (`web`: uvicorn and `cryptography`, hash-locked
under the same `exclude-newer` gate); the core never imports it, which a test proves.

| Piece | What it is |
|---|---|
| Pages and API | Every path `/x` renders a page and `/api/x` returns the same data as JSON. Queues per profile (my drafts, to validate, the lead's disputes, tripwire reviews, invariant proposals, stale golden cases and golden changes to validate, for the lead each moved case of an engineering patch whose sign-off doesn't count yet (never on their own patch), golden answer key corrections awaiting a different expert, the open release candidate); ruling detail (statement, the subject manifest, an evidence summary: the next gate's decision and reasons, the approvals with how each signer signed in); the session view (case anchor and redacted view, transcript, draft; say, classify, pick a route, ask the assistant, confirm a restatement, draft the ruling, get a full-case grant); the release candidate and its final-review manifest. A profile's pages need a role in it. |
| Writes | Every write is a POST, and before any route runs it needs this service's `Origin` and the session's CSRF token (form field or `X-CSRF-Token` header); there is no write without a session. Every write names what the person was shown: a ruling's subject id, an invariant proposal, a golden change or membership, a release manifest, or the session's latest turn (a write from an older view is refused as stale; a confirmation names a restatement the session displayed). Bodies are at most 256 KiB, forms or JSON, with no repeated field. |
| Sessions | Server-side, in memory, keyed by the SHA-256 of a random cookie value: `__Host-eitl`, `Secure`, `HttpOnly`, `SameSite=Strict`, 8 hours from sign-in at most and 30 minutes idle. Sign-in always starts a new session with a new value (no fixation). A restart signs everyone out. The provider's redirect back is cross-site, so the sign-in flow (state, nonce, PKCE verifier) is kept against its own `SameSite=Lax` cookie for 10 minutes, used once, and the callback page continues by a same-site refresh. |
| Sign-in | OIDC authorization code with PKCE (S256), EITL a confidential client (`client_secret_basic`). The ID token must be RS256 or ES256 (never `none` or an HMAC), signed by exactly one published key of that `kid` and type whose `use` and `key_ops` allow verification; `iss` exactly the issuer; `aud` holding the client id and only audiences the provider's configuration trusts, with `azp` the client id when there are several or `azp` is present; `exp` future, `iat` (required) and `nbf` not, finite numbers within 30 s (JSON's NaN and Infinity never parse); the flow's own `nonce`; a `sub`. Keys come from discovery (whose `issuer` must match) and are kept an hour at most by a monotonic clock, an expired set dropped; a token that doesn't verify fetches them again, at most once a minute, and is checked once more. All provider HTTP goes through a pluggable client (HTTPS only, no redirects, 10 s timeout), so tests use a local fake provider and no network. A browser's new sign-in flow replaces its last; flows are swept every minute and capped. Signing in again ends the session the browser had, whether or not the provider's redirect carries its cookie. |
| People and roles | `(iss, sub)` maps to a canonical person through a provisioned people table (a governed file, never derived from email or at sign-in). **Which groups grant each role, and the EITL level a signature needs, are in the governed profile** (`access: {roles: {role: [group names]}, sign_level}`), resolved at the version being acted on (a ruling's subject's). **Viewing and signing use different versions, on purpose:** a profile's pages show to whoever its *current* version's bindings give a role (so removing a group from the latest version also hides older rulings from it), while a signature is made under the version its subject names, whose roles and level apply however the profile changed since (a command governed by the profile as a whole, like a golden change or the release review, uses the latest version, resolved when the signature starts). The intent records that version, the step-up asks the provider for that version's level, the attestation names it, and the register checks it. The service file only translates per provider: the groups claim, which claim value stands for each group name, and which `acr`/`amr` values meet each level; that translation's digest is kept in every signature's audit record. A principal in no row can view what its groups allow and can't write or sign; two accounts of one person are one person to the two-person rule. |
| Step-up at signing | A signature through the service (`sign`, `clear_tripwire`, `decide_invariant`, `review_release`, `propose_golden_change`, `sign_golden_change`) is three steps: the POST names the subject the session was shown and holds an **intent with its own id and digest** (the register command and its arguments); the person signs in again at the provider (`prompt=login`, `max_age=0`, the level's `acr_values`) **as the same account**, in a flow bound to that intent; the verified sign-in becomes a **server-issued attestation** for this session, intent and profile, expiring 5 minutes after `auth_time` (missing: none is issued); a final POST naming the intent runs the one command. A new or cancelled intent ends its flows and attestation; a form or callback for another intent is refused. **The register is where it's enforced:** by default it signs only with an attestation, which it consumes once (also durably, in `signing_uses`) inside the command, and checks against the intent the command signs, the session, the profile, the profile's level, and a principal the identity adapter maps to the signer. `DEVELOPMENT_SIGNING` (no sign-in) must be passed explicitly and is named in each record it signs; the web service refuses to start over a register that signs with anything but its own attestations, unless its service file says `development = true` and the register uses `DEVELOPMENT_SIGNING`. The row keeps the person, the roles it was checked against, and the audit claims `{id, session, iss, sub, auth_time, acr, amr, levels, translation, level}`, exactly, as JSON with finite numbers; never a token. Every register command that records a signature or a signed decision goes through that boundary and names its intent the same way (`@_signs`), the engineering and triage ones included (`sign_off_move`, `queue_engineering_patch`, `record_tolerance`, `file_engineering_ticket`, `correct_answer_key`, `validate_correction`); the service shows their queues but has no forms for them yet. Only a field verdict, a grade from the host review tool, is unsigned. |
| Load | One request thread owns SQLite and the sessions; at most 64 requests wait for it (more get 503 at once), uvicorn's concurrency is bounded, and provider calls time out at 10 s. **The session assistant is off by default** (no `--assistant`). Its 60 s deadline is cooperative: checked before each model request, it can't stop a call already waiting. So before enabling a real model adapter, that adapter's calls need a hard end-to-end deadline of their own; moving model and provider waits off the SQLite thread is a later capacity step. |
| Logs | The route name and status only. Uvicorn's access log is off (it would write the callback's authorization code); an unexpected failure is logged and shown as an opaque reference, never its text. Every response carries its `Content-Type`, `Content-Security-Policy: default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`, `nosniff`, `no-referrer`, `no-store` and `DENY`; pages have no script and no inline style, and every value is escaped. |

Run it with `python -m eitl.web --config web.toml --register module:open_register`
(`open_register(identities, signing, seals)` builds the deployment's Register over the adapter
and the attestations it is given). The service file names the public origin, the
providers (issuer, client id, client-secret file, groups claim and claim values, the
provider's values for each level, trusted extra audiences), and the people file.

## Exit criteria and where they're tested

| Requirement | Adversarial test |
|---|---|
| EITL-10 transitions only from the file | `tests/test_lifecycle.py`: every state pair, through the loader and through raw SQL. Injected oracle edges are refused, and a register with altered triggers won't open. `tests/test_register_properties.py`: random command sequences from random identities. |
| EITL-11 never deleted | `tests/test_retention.py`: `DELETE`/`UPDATE` in every state are refused; reverted and superseded rulings stay readable. `tests/test_storage_integrity.py`: `REPLACE` and upserts on every row of every table are refused, from a fresh raw connection, and history stays byte-for-byte. |
| EITL-12 no self-validation | `tests/test_two_person.py`: the author, the author's second login, one person with two roles, and the lead as author. |
| EITL-13 two rounds, then dispute | `tests/test_rounds.py`: the second disagreement (rejection, revision or mixed) makes the dispute at once; a third round is refused and the ruling stays in the lead's queue. |
| EITL-14 disputes never in a candidate | `tests/test_release_candidate.py`: a build with an open dispute skips and lists it; raw SQL is refused too. `examples/refunds/tests/test_release.py`: the same with source control. |
| EITL-15 immutable subject, atomic check | `tests/test_approval_subjects.py`: an edit between view and sign, a replay, a cross-connection edit, and a thread race. `tests/test_storage_integrity.py`: appended unsigned versions, borrowed subjects, content that doesn't match its subject, and hand-written signatures and transitions. `examples/refunds/tests/test_execution_binding.py`: code changed after a check, and a changed runtime or model route. |
| Step 2: conformance kit, including canary redaction | `examples/refunds/tests/test_conformance.py`: the plugin passes; the kit catches a leak on every channel, an unplanted field, and a declared sink. |
| EITL-16 failing invariants block validation | `examples/refunds/tests/test_evidence.py`: a patch that credits closed accounts fails its check, can't run, and its ruling can't reach proposed even beside otherwise complete evidence. |
| EITL-18 the tripwire needs the lead | `test_evidence.py`: author and validator sign; validation stays blocked until the expert lead clears it on that subject; the expedited route refuses the trip anyway. |
| EITL-19 undecided blocks every gate | `test_evidence.py`: one repeat per arm; propose, validate, expedite, release and merge all refuse, through the register. A run that returned fewer cases than the plan is undecided for the missing ones. |
| EITL-20 unchanged needs positive evidence | `tests/test_classification.py` (zero repeats, failed or lost attempts, a property test over every input) and `test_evidence.py` (every candidate attempt fails: nothing is unchanged). |
| EITL-21 instability never removes a regression | `test_classification.py` and `test_evidence.py`: a criterion flagged unstable still fails on its regression. |
| EITL-22 only intended regressions, one by one, two people | `test_evidence.py`: a real label, a forged manifest claiming intended, a batch, the author twice, the validator first, a withheld label and an unadjudicated cannot_judge are refused, in code and by triggers against raw SQL. `test_provenance.py`: a label from another ruling's evaluation, a partial criterion set, a stale old revision; an unsigned rewrite, or one signed for another comparison, never erases a real regression. |
| EITL-23 golden rewrites are revisions, revertible | `test_evidence.py`: the layered order end to end; an unsigned revision fails the gate; reverting returns the original tree and the old expected value. |
| EITL-26 baselines are comparison-specific | `test_evidence.py`: different criteria give different ids; a compatible baseline is reused, not rerun. |
| EITL-27 cached runs full | `test_evidence.py`: every attempt ran in its own sandbox and the reuse decision is recorded. |
| EITL-28 idempotent submissions | `tests/test_ledger.py` (keys, receipts, changed requests, concurrent claims) and, on Temporal, `examples/refunds/tests/test_durable.py`: a lost submission response plus retry, overlapping attempts of one activity (with and without receipts), duplicate workflow starts, and a changed request under one key. `test_worker_kill.py` (deep): SIGKILL mid-activity and after the receiver committed; exactly one execution per key, or a recorded unknown that blocks. |
| Provenance and storage | `test_provenance.py`: a reused baseline with an unknown attempt; one execution referenced three times or regraded; intents registered before the plugin can queue; a target value outside its enum. `tests/test_storage_integrity.py`: an explicit-rowid REPLACE on every append-only table from a fresh connection. `tests/test_ledger.py`: dispatch without a reservation or past an unsettled predecessor; resolution through another receiver; a read-back that isn't a valid result. `test_sweep.py`: attempts settled from receipts with nothing driving them; orphaned grants; a sweep that survives one failure and stops the worker after three; requests checked before they start. `test_durable.py`: a queued successor refused while its predecessor is open, and after it closes unknown. |
| Durable claims, R1 to R4 | `examples/refunds/tests/test_attempt_effects.py` (intents before dispatch, a crash after dispatch, two workers, check receipts, a lost grant); `test_durable.py` (a terminated workflow becomes unknown within the sweep bound with no restart; a paused sender can't be resolved away and its original key reconciles); `test_history_canary.py` (no canary, path or host name in any history, on success, refusal, chained exception, timeout, cancellation, and failures before, during and after the call); `test_replay.py` (a committed history corpus replays). |
| EITL-17 bright lines file invariant proposals | `tests/test_invariant_proposals.py`: every approved ruling (validated, or a lead's approval of a dispute) files a pending proposal for the lead, including "over five hundred EUR" and "must not"; only the lead decides it, with a reason, once. |
| EITL-24 founding adoption | `examples/refunds/tests/test_golden.py`: two people with the lead, two without, three without the lead, one person twice under a second login, and a raw-SQL second signature: none activates and the gate stays undecided; the lead's signature activates it; it is adopted once. A membership edited by hand never activates. |
| EITL-25 membership changes | `test_golden.py`: one signature ships nothing and governs nothing; the proposer validating (twice, or under a second login, or by raw SQL) is refused. `test_release.py`: an approved change ships as its own commit and lands on main; a builder that changes a membership other than as signed is refused. `test_plugin.py`: the plugin has no operation that writes membership. |
| EITL-29 merge needs a full run of the head | `test_release.py`: drop a commit and merge without a rerun: refused, and the earlier review doesn't carry over; rerun, review, merge. A drop takes everything above it out; a ruling whose base isn't the release base is skipped and rolled; a forged run (the head arm being the reference again, the head compared with itself, or arms over an older membership) never merges; a builder can't claim what its commit is; the value report's denominators and unavailable measures. |
| EITL-30 the expedited path | `test_expedite.py`: it ships alone through a drained deploy; a failing invariant, an undecided required result, or a tripwire the lead cleared: back to validated with nothing deployed or merged; a ruling not based on main is refused; only a switched deploy of the receipted plan completes it, and a retried completion returns its receipt; rollback redeploys the prior build, reverts the commit and drops its rewrites. |
| Deploys and source control | `tests/test_deploy.py`: verified zero, stale and missing reports, a timed-out drain that cancels nothing, exclusion through the caller's failure, receipts, unknown workers refused, a report atomic with admission, an open run blocking the switch whatever the reports say, a released drain settling, and an unknown deploy blocking the next until its receipt is read back. `tests/test_projections.py`: a lost answer read back by its key and never moved again; absence never proves a move didn't happen; a move carries the current decision and fences it; a ref moved elsewhere is a definite refusal; only the platform's refs move; no hook runs whatever the repository's config includes. |
| EITL-01 a session opens only from a case and field | `tests/test_sessions.py`: no case id (with a plugin that would answer for one), a case the profile doesn't hold, another profile's case under either profile, an expert of another profile only, a non-expert, a field the profile doesn't grade: refused, nothing written. |
| EITL-02 the start trace | `test_sessions.py`: approved rulings in scope (validated and merged) appear; one scoped away from the case, drafts, proposals, disputes, reverted ones and another profile's never do; only this expert's verdicts on this case in this run; the view exactly as the plugin redacts it; a view hiding a scope dimension never starts. |
| EITL-03 full values only through the expert's grant | `examples/refunds/tests/test_session_assistant.py`: canaries planted in every sensitive field reach the expert through the session's grant; the token on another case, as a non-expert or as another expert is refused; another expert can't get a grant on the session; no canary, the token, or an injection hidden in a sensitive field reaches any model request or the register file. |
| EITL-04 one expert per session | `test_sessions.py`: a second expert's every command on the session is refused and nothing is added; they open their own. |
| EITL-05 sessions survive | `test_session_assistant.py`: the session's process is SIGKILLed mid-answer, after it drafted; reopened on a new connection, the transcript, base and stored patch are byte for byte what it held, the workspace rebuilds identically, and the assistant carries on. `test_sessions.py`: the same across a closed register. |
| EITL-06 triage first; every ruling records verdict and cause | `test_sessions.py`: a draft, a restatement, a confirmation or a ruling before triage is refused (in code, and for any writer by a trigger); words outside the vocabulary; a non-ruling route; patch kinds outside the route; a ruling whose triage isn't the confirmed one (code and trigger); a stored triage that isn't what the profile's routing gives, for any writer; a rules patch escaping a prompt-only route through `create`, `edit`, a validator's `revise`, a carried-over draft or raw SQL. |
| EITL-07 every matching rule; conflicts wait for the expert | `test_sessions.py`: two rules routing to different artifacts give clarification_required, and no restatement, draft or ruling until the expert picks a candidate route; a route outside the candidates is refused; no match needs a reclassification; identical routes coalesce. |
| EITL-08 no patch without a yes | `test_sessions.py`: a draft before the yes (code and trigger); restated but unconfirmed; a placeholder turn id, the restatement's id, another turn, a missing turn; a confirmation through the generic turn command or by raw SQL, or older than its triage; a yes to a stale restatement; another expert's yes; a superseded yes backing a new or edited version (code and trigger). `test_session_assistant.py`: the assistant restates and waits, and drafts only after the yes; a prompt-injected case view makes the model call `confirm`, `attach_patch`, `check` and `submit_run`, read case data, patch and restate the ruling claiming the expert agreed, three times: nothing is drafted, confirmed or attached. |
| EITL-09 conflict review at the candidate base | `test_sessions.py`: a validated, unshipped ruling surfaces, named, with its state and statement, and so does one that changed a different file (a rules ruling against a prompt draft); every approved ruling is checked and the artifacts read at the base are listed with digests; an emptied review never proposes; a ruling approved after the review makes it stale until it's recorded again. `test_session_assistant.py` (deep): on real source control, the session's base holds the validated ruling's rule and the review names it. |
| The assistant can't execute; its work is bounded | `test_session_assistant.py`: the tools' module imports only pure modules and each tool takes the snapshot and strings; with subprocesses, `os` spawning, sockets, the executor and every plugin operation that runs or grants trapped, whole sessions (one injected) reach none of them; malformed model output is recorded and never obeyed. `tests/test_session_bounds.py`: the call and byte caps per reply, paged reads and cut lines, search stopping at its limit (memory measured), the context budget, cut answers, the register's turn size, malformed arguments. `test_conformance.py`: a symlinked prompt (to a case export), a symlinked directory, a symlinked code file, a hard link and a linked root are refused at ingestion; the kit's own source variants, a harness without the hook (untested), a crash that isn't a refusal, and a link-following plugin that fails the kit. |
| Engineering patches | `tests/test_engineering_patches.py`: only engineering opens one, and only inside its allowlist (rules, prompts, `config/eitl/`, the answer key and a `..` path refused); the moved cases are derived from the run, one manifest each, a failed attempt counting as moved; **a model swap that moves two cases can't be queued until the lead signs off both**, one signature covering one case; queued by hand in the database without the lead, the build leaves it out and lists why; merge asks the gate again; **a batch sign-off** (a list of cases or manifests, another case's manifest, the whole run, a multi-case manifest by raw SQL, a second signature) is refused; **an engineer signing off as the lead**, and a lead signing off their own patch, are refused in code and by the trigger; a run on another base, or on main while a ruling stacks below, can't be queued; a commit that isn't the run's tree is refused; a drop withdraws it (and a later patch whose base is gone is skipped), it queues again, ships and reverts. `examples/refunds/tests/test_engineering.py` (deep): a real model swap moves case_048 and case_049, can't be queued before the lead signed off both, ships as one commit changing only the model's file, and merges; a swap that regresses a case never passes however much is signed off; a run record naming another patch over this run's checks is refused by the gate. `test_shipping_durable.py` (Temporal): the `EngineeringRun` workflow, its history boring and in the replay corpus, a start whose patch set isn't the patch's refused. Against forged evidence and hand-written rows: arms whose case list hides the moved cases, a candidate arm made of the reference's executions, and an arm summary its operations don't give (fast), and the same relabelling through `record_arm`, as an engineering run and as the release's full run against the real gate (deep); a 4-in-5 to 1-in-5 shift is a move with its counts; sign-off rows written by hand for an engineer, an expert or someone unknown count for nothing and don't block the lead; engineering-patch records written by hand outside the allowlist are refused by the trigger, and one opened by an expert or on a path only SQL's glob allows is refused at queue; three patches to one file ship together, reverting the first keeps the later two, and reverting one whose line changed since is refused (deep); a patch queues on a release base above a ruling whose case joins, and both ship in one candidate (deep). |
| Triage artifacts | `tests/test_triage_artifacts.py`: a tolerance and a ticket are records from their own route only; **neither carries a patch** (no draft on their route in code or SQL, no ruling on their yes, a record with a patch smuggled in refused by the trigger, nothing in the build); **a correction is created only from a session whose triage resolved to it** (a ruling's route, no yes, an unresolved triage, another expert, a yes taken back by a reclassification; by raw SQL, a ruling's yes, a superseded yes, a turn that isn't a yes; one artifact per yes); a non-golden correction is its author's record alone; **a golden correction with one person** never ships: the author validating under either login, an engineer, the platform, raw-SQL signatures as validator or as a forged author are refused, then a different expert validates and it ships, reverts, and drops as withdrawn. `test_engineering.py` (deep): a golden correction ships as one commit changing only the answer key, the head grades the case against the new answer, and reverting the commit restores the old revision; two corrections of neighbouring lines ship, reverting the first restores only its case, and reverting a correction whose case was corrected again since is refused. `test_triage_artifacts.py`: a correction with a patch in place of its old revision, a missing field, wrong types, an incomplete or extra expected answer, and a golden correction with no old revision, are refused by the trigger. |
| Signing the engineering and triage commands | `tests/test_signing_commands.py`, under a signing policy with sign-ins: the lead's sign-off on each moved case, engineering's queuing, a tolerance, a ticket, a correction in and outside the golden set and its validation are each refused, writing nothing, with no attestation and with one for another command, then sign with their own, the audit naming the sign-in; an approval row with no record, with a sign-in the boundary never consumed, or from the development policy on a register that signs with sign-ins counts for nothing; with an adapter that knows only who is acting, the lead's sign-offs count by the roles checked at signing and stop counting when the lead's account leaves the people table; an artifact record or signature row written by hand is nobody's. `tests/test_web_queues.py`: the lead's sign-off queue (not an expert's, and a development sign-off still waits) and the corrections awaiting a different expert. |
| On Temporal | `test_shipping_durable.py`: the cutoff Schedule fires on the full dev server and builds, pushes, opens the PR and runs the week's candidate (a second firing builds nothing); the Expedite workflow; a Deploy terminated mid-drain becomes unknown and blocks the next deploy and expedite until reconciled; a delayed branch move never restores a dropped commit; a lost expedite completion is retried from its receipt; the monthly staleness Schedule delivers the lead's queue. Their histories hold no paths, host names, stack frames, case values or statements, read with every payload, metadata value and string decoded (`test_history_scan.py` has positive controls for each). |

Also covered: the invariants as tests (`examples/refunds/tests/`) and the execution
stub's guarantees (`tests/test_execution.py`). The deep tier runs a 50-case baseline
and a dry run of the ruling the answer key calls for.

## How to run

Needs [uv](https://docs.astral.sh/uv/), Python 3.12 or later, and git (run with no global or
system configuration, so a signing or hook setup on the machine doesn't touch the test
repositories).

```sh
uv sync --locked          # dev tools and the web group (uvicorn, cryptography); hashes from uv.lock
uv run pytest             # fast tier: 711 tests, about 50 seconds
# Temporal tiers: the pinned servers first (fetched once, sha256-checked, into .cache/)
uv run python -I scripts/temporal_servers.py
uv run --group temporal pytest -m temporal   # 38 workflow tests, about 70 seconds
uv run --group temporal pytest -m deep       # 71 end-to-end tests and worker kills; about 2.5 minutes
uv run python examples/refunds/scripts/conformance.py   # prints a conformance report
uv run python -I examples/refunds/scripts/make_cases.py # regenerates the fake data identically
```

**A step is accepted only when all three tiers pass.** The fast tier keeps the pure,
register, ledger, coordinator, projection, invariant-proposal and scan tests. The
end-to-end tests on the refunds target, which run real sandboxed attempts and real git,
live in the deep tier (module-level `pytestmark = pytest.mark.deep`):
`examples/refunds/tests/test_evidence.py` and `test_provenance.py` (EITL-16, 18 to 23,
26, 27), and `test_golden.py`, `test_release.py` and `test_expedite.py` (EITL-24, 25,
29, 30, the value report, rollback), `test_engineering.py` (engineering patches and golden answer key
corrections end to end), and EITL-09 end to end on real source control in
`test_session_assistant.py`. So do the worker kills and the 50-case run.

There are no runtime dependencies; the library is standard library only. Temporal is
an optional dependency group, used only by `eitl.durable`, and so is the web stack,
used only by `eitl.web` (it's a default group, so the fast tier runs the web tests); a
test proves the core imports with both unavailable. Tests never download a server: they pass the cached,
re-verified binaries to `start_local(dev_server_existing_path=...)` and
`start_time_skipping(test_server_existing_path=...)` (Temporal CLI 1.9.1 and the
test server 1.40.0, the versions `temporalio` 1.34.0 uses). Dev
dependencies resolve with `exclude-newer` set, so the lock ignores releases younger
than the cut-off date.

## Interpretations of the spec

The first two were reviewed independently and ratified, with the boundary correction
noted below.

- **Rounds: a rejection counts, and the second disagreement disputes.**
  - A round is one validator review that ends without agreement. A rejection with a
    reason and a revision both count. *Why:* if only revisions counted, reject, fix,
    propose, reject could loop forever without ever reaching the lead.
  - The second disagreement since the last agreement makes the dispute at once: the
    spec's `proposed -> disputed: second round ends without agreement`. Agreement, or
    a lead's return, resets the count.
  - A revision offered as the second disagreement is not applied. Applying it would
    put text in front of the lead that no author had approved. Its content digest is
    recorded with the dispute, and the full text stays in the reviser's session.
  - A third round is refused.
- **Signatures are attributable approval records, not public-key signatures.**
  - Authentication proves the acting person; the register's HMAC receipt binds the
    verified decision and authority to exactly what they approved. Rows without a
    valid receipt never count, even if they name a real lead or copy a real sign-in.
  - The key lives outside SQLite. Verification relies on the service, configured
    verification keys and identity mapping, with local role revocation as described
    above. Database shape/append-only triggers complement that receipt.
  - Detached SSH or Sigstore signatures over the subject id would be needed for
    independent verification across an untrusted service boundary; the HMAC is a
    service approval receipt and does not provide that property.
- **Display-only formatting.** Whitespace in the statement and the order of values in
  a scope dimension are normalised before storage. They don't create a version or a
  new subject. Every other change does.
- **Target-owned files** use TOML (read by the standard library), not YAML. Only
  `lifecycle.yaml` is YAML, read by its own strict loader.
- **Golden membership** ships as `version = 0` with its current policy stamp; adoption
  lives in the register, not in the file.
- **Engineering actions** (build, roll, merge, drop, revert, deploy) aren't expert
  signatures in the spec. The database enforces their lifecycle edges and subject
  binding; who may perform them is checked by the library through the identity adapter.

- **Step 3 interpretations (ratify or change):**
  - *k = 1 per arm.* A baseline with three identical repeats of every planned pair
    supports (never proves) determinism, so the candidate starts at one repeat; any pair
    the candidate contradicts (two different results) falls back to the k = 5 / 10 rule.
  - *A regression is one case's expected answer.* One revision is one case's complete
    replacement answer, and its manifest must list every criterion that regressed on
    that case (the register recomputes the set and refuses anything less), so "one
    regression per signature" is one case.
  - *Every gate evaluates the full evidence,* including the author's propose, because
    EITL-19 says undecided blocks approval as well as validation and merge. The
    tripwire's clearance isn't needed to propose; it is needed to validate, release and
    merge, and a trip always refuses the expedited route.
  - *The tripwire metric* is the largest shift in any outcome's share between the arms,
    each matched case weighted equally (the denominator is the number of cases with
    outcomes in both arms), against `tripwire_max_shift_pct` in the profile (the spec
    leaves it to the profile).
  - *An unstable criterion blocks but never establishes:* its regressions fail and its
    improvements and unchanged results are undecided, until the profile tightens it.
  - *Adjudication* of a cannot_judge label is by any expert in the profile, once,
    bound to that reviewer record and that case; the author and a validator still sign.
  - *Golden membership* is read as it stands at the evaluated ref, and since step 4 it
    must be governed.

- **Step 4 interpretations (ratify or change):**
  - *The release base is exact.* A ruling ships in a candidate only if its evidence
    base is exactly the tree below it. Two rulings evaluated on the same main can't
    both ship in one week: the one validated second is skipped, rolled and re-run on
    the new base. Order is approval order (when a ruling entered validated, or a
    change was validated).
  - *A drop sends what was above it back to draft.* Their base changed, so they need
    new evidence and fresh approval; membership changes above it return to the queue.
  - *The register decides; source control follows.* The platform moves main itself as
    the merge button behind the register's checks. Deployed, branch protection with a
    required status the platform posts would play that part, and the platform identity
    would push only `eitl/*` and open PRs (design section 7).
  - *The final release review is the expert lead's,* and merge also needs the full run
    to pass (no required regression or undecided result, nothing unsettled behind it):
    EITL-19's "every gate" applied to the release.
  - *A triggering case joins in the ruling's commit,* derived from the signed ruling
    (its strata from the plugin's public view), rather than as a patch in its patch set.
  - *Staleness is derived:* the membership file carries its current `policy`, and a case
    stamped otherwise is stale. The monthly queue is delivered by a Schedule.
  - *The expedited gate runs twice:* at the marks (the lifecycle's guard) and right
    before the deploy; "ships alone" means its evidence base must be main as it is.
  - *Every approved ruling files an invariant proposal;* the lead declines those without
    a bright line. A pattern can't decide what a bright line is.
  - *A deploy whose caller died keeps the profile* until the same command is run to
    completion or an operator releases a blocked drain. The ruleset stamped on runs is
    the build's tree ref.
  - *A ref move is retried under a new key* only once every earlier attempt is settled
    as definitely not performed (a failed compare-and-swap); an unknown one is only ever
    read back.
  - *The source-control repository is the platform's alone.* Its local configuration
    and reflog are trusted because nobody else writes to it. A hosted PR adapter will
    need receiver-authenticated read-back.

- **Step 5 interpretations (decided where marked):**
  - *Every version stands on its author's current confirmation,* not only versions with
    patches: the statement and triage of any ruling are what its author said yes to, and
    its patches are of the kinds that yes's route allows. Drafting by hand still works
    (`create`), on the same terms.
  - *Confirmation before code (decided):* no draft patch is stored before the expert's
    yes to the restated ruling.
  - *What a session reads is what it may patch:* the files the profile's patch allowlist
    covers, read only as regular files beneath the target root. Code the profile doesn't
    let experts patch isn't shown, and case data, the answer key and the golden
    membership never are.
  - *The conflict review is the MVP form of EITL-09 (decided):* every scope-overlapping
    approved ruling, validated and unshipped included, is a possible conflict, named with
    its statement; the artifacts read at the pinned base are listed with digests. It must
    be current to propose, and it never blocks.
  - *A verdict is the host tool's right or wrong on one field in one run (decided);* a
    session loads only its run's. The triage verdict and cause are the profile's
    vocabulary.
  - *Clarifying picks a candidate route:* with several, the expert picks one of them;
    with none, they reclassify.
  - *A statement is one bounded line (decided):* not empty, at most 500 characters,
    ending in a full stop, question or exclamation mark. Sentences aren't counted.
  - *The redacted view must show every scope dimension the profile declares (decided),*
    or the session doesn't start.
  - *A session's transcript is readable by any expert in the profile;* only its own
    expert acts in it.

- **Engineering patches and triage artifacts (ratify or change):**
  - *The release reference for an engineering patch is its release base:* main, plus whatever
    validated changes stack below it in approval order (main itself when nothing does). Every
    commit is evaluated on exactly the tree below it, so the patch's run says what this patch moves,
    not what the bundle below it moves; the release's own full run against main still covers the
    whole bundle and the lead's final review. A strict "main only" reading would make a patch ship
    only as the bottom commit.
  - *A moved outcome is a moved frequency:* in any graded field, the share of attempts giving each
    value differs between the arms, exactly, or a case can't be shown unmoved (no counted attempt
    on one side). Nondeterministic targets will put more cases in front of the lead; that's the safe
    direction.
  - *A revert undoes its commit's own change on main as it is,* line by line, and refuses rather
    than undo anything since; a correction's revert restores only its case's line.
  - *A patch that moves nothing ships without a sign-off.* There's nothing to see; the lead still
    gives the release's final review. A regression can't be signed through: the engineering gate
    fails it like any full run.
  - *Engineering queues the patch with one run;* that time is its approval order. Re-running on a
    new base means queuing again; a dropped patch reads `withdrawn` until then.
  - *Engineering patches change code only,* inside the profile's `engineering_allowlist`, never the
    experts' allowlist or `config/eitl/`. In the refunds target the model is code in the tree, so a
    model swap is a code patch.
  - *A golden correction's old revision is read at the release base* when it is created, and the
    commit is materialised on the tree below it at the build; the revision manifest binds old and new
    (a moved key makes the build skip it).
  - *"Golden" means a member of the release base's membership,* stale or not.
  - *A non-golden correction is a record only:* nothing in the target's repository changes, as the
    spec says ("produces no patch").
  - *The engineering ticket and the tolerance are records,* listed per profile; closing a ticket
    and where tolerances are used later are not modelled.
  - *Restatement and confirmation work on every resolved route,* since every artifact needs the
    expert's yes to what will be recorded; drafts stay a ruling's.

## What's next

**Built:** the spec's five steps (the lifecycle core, the synthetic target and its plugin
with the conformance kit, evidence, golden governance and shipping, and case-anchored
sessions with the session assistant), durable execution on Temporal, attempts on the
Blacksand substrate with lost-result recovery and containment, engineering patches, the
triage artifacts that aren't rulings, and the web service with OIDC sign-in and step-up signing.

**Not done yet:**

- **Ticket and tolerance follow-through:** closing an engineering ticket, and using recorded
  tolerances when grading. They are records today.
- **Expediting an engineering patch:** only rulings take the expedited path.
- **The conflict review** is the mechanical MVP form (above); a model's explanation of a
  contradiction is advisory text in the transcript.
- **The service's forms for the engineering and triage commands:** it lists the lead's
  sign-off queue and the corrections awaiting validation, but signing them is through the
  register's commands (which need the same step-up attestation) from another front end.
- **An engineering patch's opener through a sign-in adapter:** opening isn't a signature, so
  an adapter that knows people only while they act (the web service's) can confirm the
  opener is an engineer only while they act; queue, build and merge then refuse for anyone
  else. Engineering works through a directory-backed adapter until opening records its own
  signed decision.
- **The web service's deployment:** Pod manifests with the manifest and native lockdown
  tests, the service proxy principal, the plugin's HTTPS binding, OIDC back-channel
  logout, and the real model adapters. The service itself, its sign-in and step-up are
  built (above) and tested locally against a fake provider.

Adapters planned behind the existing interfaces:

- **Model providers:** the Claude Agent SDK and the OpenAI Agents SDK. Each adapter
  wraps the SDK's run call and reports the model id, transport and route it actually
  used.
