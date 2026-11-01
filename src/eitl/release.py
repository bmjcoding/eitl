"""Shipping: the source-control boundary, ref moves, and the release run.

The register decides what the release branch and main hold (see
Register.build_release_candidate). `GitShipping` is the source-control boundary a
register is configured with: it builds the commits the register asks for and
tells the register what a commit is (its tree's ref in the plugin, its golden
membership), so nobody hands the register those claims.

A ruling's commit is its parent's tree with the files its checked candidate
changed, its signed golden rewrites, and its triggering case joining the
membership; a membership change's commit is the membership file rendered from
the signed result. The plugin moves trees between its store and the repository;
the platform writes only the membership file, and reads only blob ids and public
case fields.

Moving a ref is an effect with no receipt per key (a compare-and-swap doesn't
remember a first success), so it is at most once plus `unknown`. The register
reserves each move against the decision it carries; the key is written into the
ref's log as the update's reason, so a lost answer is read back by the key.

The writer fence: every move takes the repository's move lock (`flock` on a file
in the repository) before its effect is claimed and holds it until git exits; git
inherits the lock, so a git that outlives a dead worker still holds it. Since no
new sender can dispatch a key once it is unknown, a resolver that acquires the
lock proves no sender of that key is mid-move; only then does a negative
read-back settle it `not_performed`. A paused sender holds the lock, so it keeps
blocking, and when it resumes its move lands and resolves `performed`. The lock
assumes one host: every sender and resolver runs where the repository's disk is
local (a network filesystem's locks don't count).
"""

import fcntl
import os
from contextlib import closing, contextmanager
from datetime import timedelta

from . import golden
from .effects import TargetRefused, effect_key, perform, resolve
from .evidence import Policy, record, ruling_effect, value_report
from .git import MAIN, GitError, Repo, branch, pull
from .ids import timestamp, utc_now

SHA = r"[0-9a-f]{40}"
# The only refs the platform moves: main (engineering's merge, revert or expedite)
# and the release branch and PR of one profile and ISO week.
REF = r"refs/heads/main|refs/(heads|pull)/eitl/[a-z][a-z0-9_-]{0,62}/\d{4}-W(0[1-9]|[1-4]\d|5[0-3])"
MOVE_DEADLINE = timedelta(seconds=60)  # after this the sweep marks a started move unknown
LOCK = "eitl-move.lock"  # the repository's move lock, in the repository's own directory

__all__ = ["MAIN", "branch", "pull", "GitShipping", "GitRef", "move", "settle", "pr_message",
           "record_release_run"]


class GitShipping:
    """The register's source-control boundary: one repository the platform creates
    and is the only writer of, and the target's plugin, which reads the trees."""

    def __init__(self, repo: Repo, plugin, *, reader: str = "bot"):
        self.repo, self._plugin = repo, plugin  # plugin: a factory, opened per call
        self._reader = reader  # the platform principal that reads public case fields

    def head(self, profile: str) -> str:
        return self.repo.ref(MAIN)

    def describe(self, profile: str, commit: str) -> dict:
        """What a commit is: its tree's ref in the plugin, and the membership there."""
        with closing(self._plugin()) as plugin:
            ref = plugin.import_tree(self.repo, commit)
            found = plugin.get_golden(ref)
        return {"ref": ref, "membership": {k: found[k] for k in golden.FIELDS}}

    def build(self, register, profile: str, item: dict, parent: dict) -> str:
        """One commit for one included item, on `parent`."""
        files = self.repo.files(parent["commit"])
        if item["kind"] == "ruling":
            ruling = register.get(item["id"])
            subject = register.subject(item["id"]).manifest
            ctx = register.record(subject["evaluation_context_id"], "evaluation")
            check = register.record(subject["check_evidence_id"], "check")
            changed = {}
            with closing(self._plugin()) as plugin:
                # Patches touch only allowlisted paths and rewrites only the answer key,
                # so the two trees change different files of the parent.
                for ref in {check["candidate_ref"], ctx["answer_key_ref"]} - {parent["ref"]}:
                    for path, sha in self.repo.files(plugin.export_tree(ref, self.repo)).items():
                        if files.get(path) != sha:
                            changed[path] = sha
                membership = golden.membership({k: plugin.get_golden(parent["ref"])[k] for k in golden.FIELDS})
                case = ruling.content["triggering_case"]
                if case not in {c["case_id"] for c in membership["cases"]}:
                    view = plugin.get_case(case, actor=self._reader)["view"]
                    dimensions = register.profile_document(**ruling.profile)["scope_dimensions"]
                    membership = golden.apply(membership, {
                        "op": "join", "case_id": case, "ruling_id": ruling.id,
                        "strata": {d: view[d] for d in dimensions if d in view}})
                    changed["config/eitl/golden.toml"] = self.repo.blob(golden.render(membership).encode())
            message = f"{ruling.id}: {ruling.content['statement']}\n\nSubject: {ruling.subject_id}\n"
        else:
            change = register.record(item["id"], "golden_change")
            after = register.record(register.find_record("golden", "digest", change["to"]), "golden")
            changed = {"config/eitl/golden.toml": self.repo.blob(golden.render(after["membership"]).encode())}
            message = f"{item['id']}: golden {change['op']} {change['case_id']}\n"
        return self.repo.commit(self.repo.tree(files | changed), parent["commit"], message)

    def revert(self, register, profile: str, ruling_id: str, main: dict) -> str:
        """A commit on main that undoes the ruling's commit, path by path."""
        commit = register.commit_of(ruling_id)
        before = self.repo.files(self.repo.parent(commit))
        mine = self.repo.files(commit)
        files = self.repo.files(main["commit"])
        for path in set(before) | set(mine):
            if before.get(path) != mine.get(path):
                if path in before:
                    files[path] = before[path]
                else:
                    files.pop(path, None)
        ruling = register.get(ruling_id)
        return self.repo.commit(self.repo.tree(files), main["commit"],
                                f"Revert {ruling.id}: {ruling.content['statement']}\n")

    def pr(self, register, profile: str, rc) -> str:
        """The PR: a commit on the head, same tree, whose message is the PR's body."""
        head = rc.head["commit"]
        return self.repo.commit(self.repo.git("rev-parse", f"{head}^{{tree}}"), head, pr_message(register, rc))


# -- moving refs to match the register ---------------------------------------------


class GitRef:
    """A compare-and-swap on one ref. No receipt per key, so at most once; the key
    goes into the ref's log as the update's reason, which is how it's read back.
    The repository's move lock is the writer fence (see the module's notes)."""

    name = "git.update_ref"
    receipts = False
    request_fields = {"ref": REF, "old": f"({SHA})?", "new": SHA}
    result_fields = {"ref": REF, "new": SHA}

    def __init__(self, repo: Repo, ledger=None):
        self.repo, self._ledger = repo, ledger  # the ledger, for reading back
        self._held = None

    @contextmanager
    def fenced(self):
        """Hold the repository's move lock, waiting for any other move."""
        fd = os.open(self.repo.path / LOCK, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            self._held = fd
            yield
        finally:
            self._held = None
            os.close(fd)  # releases it, unless a git still running holds it

    def perform(self, key, request, register):
        try:
            self.repo.update(request["ref"], request["new"], request["old"] or None, key, hold_fd=self._held)
        except GitError:
            raise TargetRefused("refused") from None  # git ran and said no: the ref was elsewhere
        return {"ref": request["ref"], "new": request["new"]}, []

    def read_back(self, key):
        effect = self._ledger.effect(key)
        moved = self.repo.logged(effect.request["ref"], key) if effect and effect.request else None
        if moved is not None and moved == effect.request["new"]:
            return "performed", {"ref": effect.request["ref"], "new": moved}
        return "absent", None  # alone it proves nothing: resolve() needs authority_ended first

    def authority_ended(self, key):
        """Proof no sender of this key is mid-move: the move lock is free. Its
        sender took the lock before claiming the key, and nothing dispatches the
        key once it is unknown, so a free lock means that sender, and any git it
        started, has finished or died."""
        fd = os.open(self.repo.path / LOCK, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return None
            return f"the move lock was free when {key} was resolved"
        finally:
            os.close(fd)


def move(register, target: GitRef, profile: str, ref: str) -> dict | None:
    """Move `ref` to where the register's decision puts it now: one logical request,
    reserved against that decision (Register.ref_move), at most once. An unknown
    keeps the ref's scope reserved, which blocks the next move of it and any
    command that would change where it should go, until it is read back."""
    with target.fenced():  # before the claim, until git exits
        plan = register.ref_move(profile, ref)
        if plan is None:
            return None
        workflow_id = plan["workflow_id"]
        try:
            return perform(register, target, effect_key("git", workflow_id, "move"), scope=plan["scope"],
                           workflow_id=workflow_id, occurrence="move", kind=target.name, request=plan["request"],
                           deadline=timestamp(utc_now() + MOVE_DEADLINE))
        finally:
            register.ledger.release(workflow_id)


def settle(register, target, key: str) -> str:
    """Read an unknown effect back through its own receiver and, once it is
    settled, release the request's scope."""
    outcome = resolve(register.ledger, target, key)
    register.ledger.release(register.ledger.effect(key).workflow_id)
    return outcome


def pr_message(register, rc) -> str:
    """Per included item: statement, scope, approvals and dry-run numbers."""
    if not rc.items:
        return f"{rc.branch}: closed, nothing left to merge on {rc.main['commit']}\n"
    lines = [f"{rc.branch}: {len(rc.items)} commit(s) on {rc.main['commit']}", ""]
    for item in rc.items:
        if item["kind"] != "ruling":
            change = register.record(item["id"], "golden_change")
            lines += [f"- {item['id']}: golden {change['op']} {change['case_id']}", ""]
            continue
        ruling = register.get(item["id"])
        approvals = ", ".join(f"{s.capacity} {s.signer}" for s in ruling.signatures
                              if s.decision == "approve" and s.subject_id == ruling.subject_id)
        counts = ruling_effect(register.subject(ruling.id).manifest["evaluation_context_id"], register)
        lines += [f"- {ruling.id}: {ruling.content['statement']}", f"  scope: {ruling.content['scope']}",
                  f"  approvals: {approvals}", f"  dry run {ruling.content['dry_runs']}: {counts}", ""]
    return "\n".join(lines)


# -- the release's full run -----------------------------------------------------------


def record_release_run(register, *, profile: dict, period: str, workflow_id: str, head: dict, checks: dict,
                       baseline_id: str, candidate_id: str, created_at: str) -> str:
    """The full run of a head against the release reference, and its value report.
    The reference (the candidate's main) and the membership (the head's) are
    never part of the run: whoever checks it derives them from the candidate."""
    rc = register.release_candidate(profile["name"], period)
    p = Policy.from_document(register.profile_document(**profile)["evaluation"])
    run = record("release_run", {
        "release": {"profile": profile["name"], "period": period}, "profile": profile,
        "workflow_id": workflow_id, "head": head,
        "reference_check_id": checks["reference"], "candidate_check_id": checks["candidate"],
        "baseline_id": baseline_id, "candidate_id": candidate_id,
        "policy": {"version": p.version, "digest": p.digest},
        "items": [{"id": i["id"], "kind": i["kind"], "evaluation_id": register.subject(i["id"]).manifest[
            "evaluation_context_id"] if i["kind"] == "ruling" else None} for i in rc.items],
        "created_at": created_at,
    })
    register.record_evidence([run], request_id=f"release-run/{run['id']}")
    register.record_evidence([value_report(run, register)], request_id=f"value-report/{run['id']}")
    return run["id"]
