"""Moving refs in source control: each move carries the register's current
decision, reserved in the same transaction as it is read; it is at most once plus
unknown, and an unknown is reconciled only by reading the ref back by the
effect's key, never by moving it again, and never by absence (design 1.3, R2)."""

import multiprocessing
import threading

import pytest

from eitl.seals import DEVELOPMENT_SEAL

from eitl.canonical import digest
from eitl.effects import EffectFailed
from eitl.git import MAIN, Repo, branch, pull
from eitl.identity import DEVELOPMENT_SIGNING
from eitl.ledger import LedgerRefused
from eitl.register import Refused
from eitl.release import GitRef, move, settle
from helpers import BASE, MEMBERSHIP, IDENTITIES, PLUGINS, Clock, SwitchGate, drive, passing_report, PROFILE, OTHER

PERIOD = "2026-W01"
BRANCH = branch("refunds", PERIOD)


class RepoShipping:
    """A boundary over a real repository, whose commits carry nothing but a marker."""

    def __init__(self, repo):
        self.repo = repo
        self.main = repo.commit(repo.tree({"rules.toml": repo.blob(b"version 0\n")}), None, "main\n")
        repo.update(MAIN, self.main, None, "seed")

    def head(self, profile):
        return self.main

    def describe(self, profile, commit):
        return {"ref": BASE if commit == self.main else digest(commit), "membership": MEMBERSHIP}

    def build(self, register, profile, item, parent):
        tree = self.repo.tree({"rules.toml": self.repo.blob(item["id"].encode())})
        return self.repo.commit(tree, parent["commit"], f"{item['id']}\n")

    def revert(self, register, profile, ruling_id, main):
        return self.repo.commit(self.repo.tree({"rules.toml": self.repo.blob(b"version 0\n")}), main["commit"],
                                f"revert {ruling_id}\n")

    def pr(self, register, profile, rc):
        return self.repo.commit(self.repo.tree({}), rc.head["commit"], "pr\n")


class Lossy(GitRef):
    """Loses the answer: after git moved the ref, or before it was ever asked."""

    def __init__(self, repo, ledger, *, when):
        super().__init__(repo, ledger)
        self.when, self.calls = when, 0

    def perform(self, key, request, register):
        self.calls += 1
        if self.when == "before":
            raise ConnectionError("the request never arrived")
        super().perform(key, request, register)
        raise ConnectionError("the response was lost")


@pytest.fixture
def world(tmp_path):
    from eitl.register import Register
    repo = Repo.init(tmp_path / "target.git")
    reg = Register(tmp_path / "register.sqlite3", identities=IDENTITIES, signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True, gates=SwitchGate(), clock=Clock(),
                   shipping=RepoShipping(repo), plugins=PLUGINS)
    reg.add_profile(PROFILE, passing_report(PROFILE))
    reg.add_profile(OTHER, passing_report(OTHER))
    rulings = [drive(reg, "validated"), drive(reg, "validated", body="other")]
    yield reg, repo, rulings
    reg.close()


def moves(repo, ref=BRANCH) -> int:
    log = repo.path / "logs" / ref
    return len(log.read_text().splitlines()) if log.exists() else 0


def the_effect(reg):
    (effect,) = [e for e in reg.ledger.effects() if e.target == GitRef.name]
    return effect


def test_a_lost_answer_is_read_back_by_its_key_and_never_moved_again(world):
    reg, repo, (ruling, _) = world
    rc = reg.build_release_candidate("refunds", PERIOD, actor="bot")
    lossy = Lossy(repo, reg.ledger, when="after")
    with pytest.raises(EffectFailed, match="unknown"):
        move(reg, lossy, "refunds", BRANCH)
    effect = the_effect(reg)
    assert effect.state == "unknown" and repo.ref(BRANCH) == rc.head["commit"] and moves(repo) == 1
    # The same move again attaches to the same key and never dispatches.
    with pytest.raises(EffectFailed, match="unknown"):
        move(reg, lossy, "refunds", BRANCH)
    assert lossy.calls == 1 and moves(repo) == 1
    # Nothing that would change where the branch goes can happen meanwhile.
    with pytest.raises(Refused, match="ref_busy"):
        reg.drop(ruling, actor="eng", reason="breaks billing")
    assert settle(reg, GitRef(repo, reg.ledger), effect.key) == "performed"
    dropped = reg.drop(ruling, actor="eng", reason="breaks billing")
    move(reg, GitRef(repo, reg.ledger), "refunds", BRANCH)  # from where the read-back put it
    assert repo.ref(BRANCH) == dropped.head["commit"] and moves(repo) == 2


def test_absence_never_proves_a_move_did_not_happen(world, tmp_path):
    """However long ago: the old sender may be paused just before git, and resume."""
    reg, repo, (ruling, _) = world
    rc = reg.build_release_candidate("refunds", PERIOD, actor="bot")
    entered, go = threading.Event(), threading.Event()

    class Paused(GitRef):
        def perform(self, key, request, register):
            entered.set()
            assert go.wait(10)
            return super().perform(key, request, register)

    def sender():
        from eitl.register import Register
        mine = Register(tmp_path / "register.sqlite3", identities=IDENTITIES, signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True, gates=SwitchGate(),
                        shipping=reg._shipping)
        try:
            move(mine, Paused(repo, mine.ledger), "refunds", BRANCH)
        finally:
            mine.close()
    thread = threading.Thread(target=sender)
    thread.start()
    assert entered.wait(10)
    effect = the_effect(reg)
    reg.ledger.mark_unknown(effect.key, "its activity closed")  # what the sweep does
    with pytest.raises(LedgerRefused, match="sender_live"):
        settle(reg, GitRef(repo, reg.ledger), effect.key)
    with pytest.raises(Refused, match="ref_busy"):
        reg.drop(ruling, actor="eng", reason="breaks billing")
    go.set()
    thread.join(10)
    assert repo.ref(BRANCH) == rc.head["commit"]  # it did move
    assert reg.ledger.effect(effect.key).events[-1][:2] == ("resolved", "performed")  # its late answer


def test_a_move_carries_the_current_decision_and_fences_it(world):
    """The head a move carries is read in the same transaction as its reservation,
    and a drop waits while it is reserved: no move can restore a dropped commit."""
    reg, repo, (ruling, _) = world
    reg.build_release_candidate("refunds", PERIOD, actor="bot")
    plan = reg.ref_move("refunds", BRANCH)  # a workflow about to move the branch
    with pytest.raises(Refused, match="ref_busy"):
        reg.drop(ruling, actor="eng", reason="breaks billing")
    reg.ledger.release(plan["workflow_id"])  # it gave up before moving anything
    dropped = reg.drop(ruling, actor="eng", reason="breaks billing")
    move(reg, GitRef(repo, reg.ledger), "refunds", BRANCH)  # a late move reads the decision now
    assert repo.ref(BRANCH) == dropped.head["commit"]


def test_a_ref_moved_elsewhere_is_a_definite_refusal(world):
    reg, repo, _ = world
    rc = reg.build_release_candidate("refunds", PERIOD, actor="bot")
    repo.update(BRANCH, repo.ref(MAIN), None, "someone outside the platform")
    with pytest.raises(EffectFailed, match="refused"):
        move(reg, GitRef(repo, reg.ledger), "refunds", BRANCH)
    assert the_effect(reg).state == "failed" and repo.ref(BRANCH) != rc.head["commit"]


def test_only_the_platforms_refs_move(world):
    reg, repo, _ = world
    for ref in ("refs/heads/feature", "refs/tags/v1"):
        with pytest.raises(Refused, match="unknown_ref"):
            move(reg, GitRef(repo, reg.ledger), "refunds", ref)


def test_no_hook_runs_whatever_the_repositorys_config_includes(tmp_path):
    repo = Repo.init(tmp_path / "r.git")
    hooks, ran = tmp_path / "hooks", tmp_path / "ran"
    hooks.mkdir()
    hook = hooks / "reference-transaction"
    hook.write_text(f'#!/bin/sh\necho "$1" >> "{ran}"\n')
    hook.chmod(0o700)
    included = tmp_path / "included"
    included.write_text(f"[core]\n\thooksPath = {hooks}\n")
    repo.git("config", "include.path", str(included))
    repo.update(MAIN, repo.commit(repo.tree({}), None, "t\n"), None, "t")
    assert not ran.exists()


def _paused_sender(db, repo_path, main, reached, go):
    """A sender in its own process: claims its move, then stops before git."""
    from eitl.register import Register
    repo = Repo(repo_path)
    shipping = RepoShipping.__new__(RepoShipping)
    shipping.repo, shipping.main = repo, main
    reg = Register(db, identities=IDENTITIES, signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True, gates=SwitchGate(), shipping=shipping)

    class Paused(GitRef):
        def perform(self, key, request, register):
            reached.set()
            go.wait(60)
            return super().perform(key, request, register)
    move(reg, Paused(repo, reg.ledger), "refunds", BRANCH)


def test_a_sender_killed_before_git_is_settled_not_performed_through_the_move_lock(world, tmp_path):
    """While the sender lives it holds the repository's move lock, so nothing can
    say it won't move the ref. Once it is dead the lock is free, a negative
    read-back settles it, and the decisions it fenced can go on."""
    reg, repo, (ruling, _) = world
    reg.build_release_candidate("refunds", PERIOD, actor="bot")
    spawn = multiprocessing.get_context("spawn")
    reached, go = spawn.Event(), spawn.Event()
    sender = spawn.Process(target=_paused_sender,
                           args=(tmp_path / "register.sqlite3", repo.path, reg._shipping.main, reached, go))
    sender.start()
    assert reached.wait(60)
    effect = the_effect(reg)
    assert effect.state == "started"
    reg.ledger.mark_unknown(effect.key, "its activity is no longer pending")  # what the sweep does
    with pytest.raises(LedgerRefused, match="sender_live"):  # alive, holding the lock
        settle(reg, GitRef(repo, reg.ledger), effect.key)
    sender.kill()
    sender.join(10)
    assert settle(reg, GitRef(repo, reg.ledger), effect.key) == "not_performed"
    assert repo.ref(BRANCH) is None
    dropped = reg.drop(ruling, actor="eng", reason="breaks billing")  # no longer fenced
    move(reg, GitRef(repo, reg.ledger), "refunds", BRANCH)  # a new attempt, under a new key
    assert repo.ref(BRANCH) == dropped.head["commit"]


def test_a_reserved_pr_move_fences_a_drop_and_an_empty_candidate_closes_its_pr(world):
    reg, repo, (ruling, _) = world
    rc = reg.build_release_candidate("refunds", PERIOD, actor="bot")
    pr = pull("refunds", PERIOD)
    plan = reg.ref_move("refunds", pr)  # a PR move about to carry the head
    with pytest.raises(Refused, match="ref_busy"):
        reg.drop(ruling, actor="eng", reason="breaks billing")
    move_plan = plan  # its sender completes the move it reserved
    from eitl.effects import effect_key, perform
    with GitRef(repo, reg.ledger).fenced():
        perform(reg, GitRef(repo, reg.ledger), effect_key("git", move_plan["workflow_id"], "move"),
                scope=move_plan["scope"], workflow_id=move_plan["workflow_id"], occurrence="move",
                kind=GitRef.name, request=move_plan["request"], deadline=None)
    reg.ledger.release(move_plan["workflow_id"])
    assert repo.parent(repo.ref(pr)) == rc.head["commit"]
    dropped = reg.drop(ruling, actor="eng", reason="breaks billing")
    assert dropped.items == ()
    move(reg, GitRef(repo, reg.ledger), "refunds", pr)  # the empty candidate's PR closes
    assert repo.parent(repo.ref(pr)) == dropped.head["commit"] == repo.ref(MAIN)
