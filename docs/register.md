# The register

`Register(path, *, identities, gates, lifecycle=None, clock=utc_now, shipping=None, plugins=None,
signing=None, seals=None, development=False)` holds rulings, versions, approval subjects,
signatures, transitions, evidence, the effect ledger and sessions in one SQLite file.

## Storage rules

The `register.py` docstring states them: insert-only triggers that hold for any connection, sealed
`lifecycle_edges` and `command_edges` tables, transitions only along lifecycle edges from the
current state on the current subject with the expert's signature, new versions in draft with a
subject naming that exact version, and one `BEGIN IMMEDIATE` transaction per command. Also:

- An insert that collides with an existing key is refused, so `INSERT OR REPLACE` and upserts never
  delete a row.
- Every open checks the whole schema, every trigger and both oracle tables against the code and the
  packaged `lifecycle.yaml`; anything altered, or another schema version, refuses to open. Registers
  aren't migrated.
- `approval_subject_id = sha256(canonical_json(manifest))`. Reads fail closed, signing paths
  included, unless the subject id hashes the stored manifest and the manifest names the stored
  content's hash.
- A refused command (`Refused`, `StaleSubject`) writes nothing.

## The approval verifier

An approval row is a record, not authority. `Register._verify` is the one verifier for ruling
signatures, founding adoption, membership changes, revision and engineering sign-offs, artifact
signatures, release reviews, tripwire clearances, adjudications, invariant decisions and engineering
queue decisions. A row counts only when:

- its seal is an HMAC-SHA256 under a configured key over the row's sequence, row and request ids,
  kind, reference or subject, ruling and epoch, canonical person, capacity, decision, reason, time,
  roles verified at signing, authentication audit, profile version, command intent and key id
  (sorted, finite UTF-8 JSON; constant-time comparison);
- the capacity's role is in the sealed signing-time role snapshot and the decision is one that
  capacity may make;
- the canonical identity mapping survives: a sign-in approval needs its consumed attestation audit
  and the same `(issuer, subject) -> person` row in the people table; a local adapter also needs the
  person to hold the role at verification, so local revocation applies;
- the author, distinct-person and quorum rules hold. Only verified rows fill a once or quorum slot.

Audit reads keep unverified rows (`Signature.verified`). Shipping, joins, expedite and sessions need
every signed move since draft verified (`_ruling_unverified`); merge rechecks each included change
and correction, and no build, run or review replaces a missing approval. Only a verified author
signature spends an artifact's confirmation, and a retry returns that sealed result. Signed
request-id replays need a sealed receipt; unsigned host grades have their own namespace.

## Seals

`seals=SealKeys(active, keys)`: one active signing key id and every retained verification key, each
private raw bytes of at least 32 bytes, held only in memory. With no keys a register counts no
approvals and refuses to sign; there is no default key. `eitl.seals.load(path)` reads:

```toml
active = "current"
[keys]
current = "approval-current"      # paths relative to this file; raw bytes, at most 4 KiB
previous = "approval-previous"
```

The TOML has exactly `active` and `keys` and is read up to 64 KiB. Key files aren't trimmed or
decoded. Give the web service and the worker's `Activities(..., seals=keys, identities=identities)`
the same configuration; activities pass it to every register they open, and keys are never workflow
arguments or results. The worker's admission reader needs no keys: it checks request shape and
provenance, never approval. The web service file names `seal_keys_file`; startup refuses absent
keys, or a register factory using other keys or another signing policy.

**Rotation.** Add the new key to every reader's verification set, then switch `active`; keep old
keys for as long as their approvals must count. Never reuse an id for different bytes. Removing a
verification key makes its receipts stop counting, and losing it loses the ability to verify them.
Back up the key configuration separately under the same access controls. Don't re-seal rows or
accept unsealed approvals.

**Scope.** An HMAC proves issuance by the trusted service, not public authorship. Compromise of the
key files or the application code is outside this boundary; ordinary SQL inserts with all triggers
installed are inside it.

**Development.** `DEVELOPMENT_SEAL` works only with `DEVELOPMENT_SIGNING` and `development=True`.
Its public bytes are refused by `SealKeys` under every id, so configuring them as a real key can't
make development receipts count. The web service also needs `development = true` in its own file to
accept that wiring.

## Identity and signing

The `identity.py` docstring states the adapter and signing-policy contract. `LocalIdentities` is the
development adapter and `eitl.web.auth.WebIdentities` the sign-in one. With `signing=None` (the
default) every signature and signed decision consumes a sign-in attestation once inside the command,
also durably in `signing_uses`; `DEVELOPMENT_SIGNING` must be named and is recorded in each row it
signs. Every signing command goes through `@_signs`; only a field verdict, the host review tool's
grade, is unsigned. The step-up flow is in [web](web.md#sign-in-and-step-up).
