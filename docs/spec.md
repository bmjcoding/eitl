# Spec interpretations and tests

## Interpretations

Where the spec leaves a choice, EITL reads it this way.

**Lifecycle and signatures**
- A round is one validator review that ends without agreement; a reasoned rejection and a revision
  both count. The second disagreement since the last agreement disputes at once (`proposed ->
  disputed`); agreement or a lead's return resets the count; a third round is refused. A revision
  offered as the second disagreement isn't applied; its digest is recorded with the dispute.
- A signature is an attributable approval record, not a public-key signature: authentication proves
  the person and the HMAC receipt binds the decision to the subject. Independent verification across
  an untrusted service would need detached signatures over the subject id.
- Statement whitespace and the order of a scope dimension's values are display-only; every other
  change is a new version and subject.
- Target-owned files are TOML; only `lifecycle.yaml` is YAML, read by its strict loader.
- Engineering actions (build, roll, merge, drop, revert, deploy) aren't expert signatures; the
  database enforces their edges and the identity adapter decides who may perform them.

**Evidence**
- k = 1 per arm follows three identical baseline repeats of every planned pair; a contradicted pair
  falls back to the k = 5 / 10 rule.
- A regression is one case's expected answer, so one revision covers one case and every criterion
  that regressed there.
- Every gate, the author's propose included, evaluates the full evidence (EITL-19); the tripwire's
  clearance is needed to validate, release and merge, not to propose.
- The tripwire weights each matched case equally; its threshold is the profile's. An unstable
  criterion blocks but never establishes. Any expert in the profile adjudicates a `cannot_judge`
  label, once.

**Shipping**
- The release base is exact: of two rulings evaluated on one main, only the first validated ships
  that week. Order is approval order; a drop sends everything above it back.
- The platform moves main itself, as the merge button behind the register's checks. The final
  release review is the expert lead's, and merge also needs a passing full run.
- A triggering case joins in the ruling's own commit; staleness follows the `policy` stamp; every
  approved ruling files an invariant proposal, and the lead judges whether it draws a bright line.
- The expedited gate runs at the marks and before the deploy; "ships alone" means its base is main.
- An engineering patch is evaluated on its release base, so its run shows what this patch moves. A
  moved outcome is a moved value frequency, the direction that shows the lead more cases. A patch
  that moves nothing needs no sign-off.
- A revert undoes its own commit's change on main as it is and refuses rather than undo later work.
- "Golden" means a member of the release base's membership, stale or not. A non-golden correction,
  a ticket and a tolerance are records only.

**Sessions**
- Every version, with or without patches, stands on its author's current confirmation, and no draft
  patch exists before that yes. Restatement and confirmation apply to every resolved route.
- A session reads only the files the patch allowlist covers; case data, the answer key and golden
  membership are never shown.
- The conflict review is the MVP form of EITL-09: advisory, current at propose, never blocking.
- A verdict is the host tool's right or wrong on one field in one run. Clarifying picks a candidate
  route, or with none, reclassifies. A redacted view missing a scope dimension starts no session.

## Requirements and tests

Paths are under `tests/`, or `examples/refunds/tests/` when they start with `refunds/`.

| Requirement | Tests |
|---|---|
| EITL-10 transitions only from the file; EITL-11 nothing deleted | `test_lifecycle.py`, `test_register_properties.py`, `test_retention.py`, `test_storage_integrity.py` |
| EITL-12 no self-validation; EITL-13 two rounds, then dispute | `test_two_person.py`, `test_rounds.py` |
| EITL-14 disputes never in a candidate | `test_release_candidate.py`, `refunds/test_release.py` |
| EITL-15 immutable subject, atomic check | `test_approval_subjects.py`, `test_storage_integrity.py`, `refunds/test_execution_binding.py` |
| EITL-16 invariants, 18 tripwire, 19 undecided, 23 revertible rewrites, 26 baselines, 27 cached runs | `refunds/test_evidence.py` |
| EITL-17 invariant proposals | `test_invariant_proposals.py` |
| EITL-20 unchanged needs evidence; EITL-21 instability keeps regressions | `test_classification.py`, `refunds/test_evidence.py` |
| EITL-22 intended regressions only, one case, two people | `refunds/test_evidence.py`, `refunds/test_provenance.py` |
| EITL-24 founding adoption; EITL-25 membership changes | `refunds/test_golden.py`, `refunds/test_release.py`, `refunds/test_plugin.py` |
| EITL-28 idempotent submissions | `test_ledger.py`, `refunds/test_durable.py`, `refunds/test_worker_kill.py` |
| EITL-29 merge needs a full run of the head | `refunds/test_release.py` |
| EITL-30 the expedited path | `refunds/test_expedite.py` |
| EITL-01 to 09 sessions, grants, survival and triage | `test_sessions.py`, `refunds/test_session_assistant.py` |
| Conformance and source ingestion | `refunds/test_conformance.py` |
| Provenance, ledger and sweep | `refunds/test_provenance.py`, `test_ledger.py`, `refunds/test_sweep.py`, `refunds/test_attempt_effects.py`, `refunds/test_durable.py` |
| Boring histories and replay | `refunds/test_history_canary.py`, `refunds/test_history_scan.py`, `refunds/test_replay.py` |
| Blacksand executor and recovery | `test_blacksand_executor.py`, `test_receipt_reads.py`, `refunds/test_attempt_recovery.py`, `refunds/test_check_recovery.py` |
| Deploys and ref moves | `test_deploy.py`, `test_projections.py` |
| Assistant bounds and isolation | `test_session_bounds.py`, `refunds/test_session_assistant.py` |
| Engineering patches and triage artifacts | `test_engineering_patches.py`, `test_triage_artifacts.py`, `refunds/test_engineering.py` |
| Seals and signing | `test_seal*.py`, `test_signing_commands.py`, `test_signing_identity.py` |
| Shipping on Temporal | `refunds/test_shipping_durable.py` |
| Web service | `test_web_*.py` |
| Remote boundary | `test_remote_*.py`, `test_proxy_adapters.py` |
| Deployment | `test_deployment.py`, `test_deployment_fixes.py`, `test_deployment_native.py`, `test_core_dependencies.py` |
