# Golden governance and shipping

The register decides; source control and the deploy coordinator follow. What goes into a release,
what a commit is (its tree ref and membership), what a full run compared and what an expedite
deploys are derived from records or through the configured source-control boundary, never from a
list or claim a caller supplies. Module docstrings: `golden.py`, `release.py`, `git.py`,
`deploy.py`.

## Golden membership

The `golden.py` docstring states the file (`config/eitl/golden.toml`, references only), founding
adoption (three distinct people including the lead, once per profile), one-case changes by two
experts, joins and staleness. In addition:

- Founding signatures and changes count only through the verifier; an approved change is a commit
  in the next release, and dropping it withdraws it.
- A join is bound to the approving subject and version and governs only while exactly that approval
  stands, through build and merge. The register refuses a commit that changes the membership any
  other way.
- Every evaluation pins the membership it was planned from; the gate passes only if it is the
  founding membership or reached from it by governed changes and joins.
- Every approved ruling files a pending invariant proposal (EITL-17) in the same transaction; the
  expert lead accepts or declines it, with a reason, once.

## Release candidate, drop and merge

- **Build.** At the cutoff, `eitl/<profile>/<iso-week>` gets one deterministic commit per validated
  ruling, approved membership change, queued engineering patch or validated golden answer-key
  correction, in approval order, on the register's main. `GitShipping` builds each commit the
  register asks for; a builder can only name a commit, and its tree ref and membership are derived
  through the plugin. A ruling is included only if its evidence base is exactly the tree below it;
  otherwise it is skipped, listed and rolled with its dry runs marked for rebase. Disputed rulings
  are skipped and listed. `release_base` runs the same walk and gives the base a new dry run must
  start from.
- **Drop (EITL-29).** Takes a commit and everything above it out: rulings return to draft,
  membership changes to the queue, engineering patches read `withdrawn`.
- **Full run and value report.** The head against the candidate's main, both graded against the
  head's answer key over the head's governed membership. The report gives per-criterion and
  per-group results with denominators (groups under 15 cases are diagnostic only), matched resource
  use (`unavailable`, never 0, when unmeasured; cost and retries aren't reported), which claims the
  evidence supports, and each ruling's own effect against its own base.
- **Merge.** Needs the latest full run to be of exactly the current head and pass, the expert lead's
  final review binding the head, every included subject, the run and the value report, main unmoved
  since the build, and every included item's evidence and approvals still passing. The PR lists each
  ruling's statement, scope, approvals and dry-run numbers, and each engineering patch's opener, run
  and signed-off moves.

## Source control and ref moves

`git.py` drives a bare repository **the platform creates and alone writes**; its configuration and
reflog are trusted only on that basis. Git runs with no global or system configuration, hooks off
and a fixed identity and date. Only `main` and `eitl/<profile>/<week>` move. Ref moves are at most
once plus `unknown` (the `release.py` docstring): each is reserved by `Register.ref_move` in a
`git/<profile>/<ref>` scope with the register's current decision, drop, merge, expedite completion
and revert are refused while their ref is moving, and a new key is used only after every earlier
attempt settled as not performed.

## Deploys, expedite and rollback

- **Coordinator.** `LocalCoordinator`'s contract is in the `deploy.py` docstring. Also: a command
  whose from-build isn't the serving build is refused; no admitted run may be open at the switch; a
  drain an operator released reads back as `released`. `CoordinatorDeploy` is exactly once; an
  unknown deploy blocks the next in `deploy/<profile>`. The ruleset stamped on runs is the build's
  tree ref.
- **Expedited path (EITL-30).** The gate runs at the author's and validator's marks and again right
  before the deploy: check and invariants pass, no golden regression, nothing required undecided, the
  tripwire not tripped even if cleared, and the base is main as it is. Failing returns it to
  validated. Passing fixes one receipted plan (subject, main, build, ruleset, served from-build) that
  a retry gets again; main is fenced from plan to completion, and only a switched deploy of the plan
  completes it, receipted.
- **Rollback.** The same drained deploy of the prior build, then a commit on main undoing the
  ruling's commit path by path; the ruling is reverted and its golden rewrites leave the active set.

## Engineering patches

A model swap, dependency bump or refactor, opened by an engineer and shipped through a ruling's
evaluation, gate, release and deploy machinery.

- **Opening.** `open_engineering_patch(profile, kind=..., summary=..., patches=[...])`: `code`
  patches inside `engineering_allowlist`, outside the experts' `patch_allowlist` and `config/eitl/`,
  checked again at queue, build and merge and by trigger. Opening is authoring, not a signature.
- **Run and gate.** `EngineeringRun` compares the release base (main plus what stacks below the
  patch) with the patch on it over every non-stale governed case, graded against the base's answer
  key. The gate needs checks of exactly that base and patch, passing invariants, nothing required
  regressed or undecided, nothing unsettled behind the run, and no expiry.
- **Moved outcomes.** A case moved if, for any graded field, the share of its counted attempts
  giving each value differs between the arms, or either arm has nothing to show. Each moved case is
  one `engineering_moves` manifest. Queue, build and merge also count every planned case, so a
  planned case the run never ran is a move nobody can sign off.
- **Sign-off and queue.** `sign_off_move(run, case, move_id=...)`: the expert lead, one case per
  signature, once, never on a patch they opened. `queue_engineering_patch(patch, run_id=...)`:
  engineering's signed decision; the run must be of this patch on the current release base, pass the
  gate, and every move must be signed off. A patch that moves nothing needs no sign-off. Its commit
  must be exactly the tree its run ran.
- **Revert.** A shipped patch or correction reverts by commit: a three-way merge per file against
  main as it is, keeping later changes and refusing (`revert_conflict`) when a later change touched
  the same lines.

## Triage artifacts

A non-ruling route creates exactly its artifact, on the author's current confirmation and with
only its typed fields, so no patch rides along. Creating one is the author's signature; a golden
correction's author signs its revision manifest instead.

| Artifact | Route | Command |
|---|---|---|
| Recorded tolerance | `both_defensible` | `record_tolerance(session)`; listed by `artifacts(profile, "tolerance")`. |
| Engineering ticket | `input_missing`, or an extraction error routed to intake | `file_engineering_ticket(session)`; listed by `artifacts(profile, "engineering_ticket")`. |
| Answer-key correction | `target_correct`, `stale_key` | `correct_answer_key(session, expected={...})` with the replaced `expected_revision` read at the release base. Outside the golden membership it is the signed record alone. A golden case needs `validate_correction` by a different expert; its commit is the plugin's `materialise_revision` on the tree below it, and its revert is `restore_revision` of that case's line only. |
