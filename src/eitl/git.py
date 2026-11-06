"""A local bare repository standing in for the target's source control.

Plumbing only, through the git binary, with a hermetic environment: no global or
system configuration (so no signing or identity from whoever runs it), hooks
pinned off, a fixed platform identity and a fixed date, so the same tree, parent
and message always make the same commit. Every ref update records its reason in
the reflog, which is how a lost answer is read back.

The platform creates this repository and is its only writer; its local
configuration is trusted only on that basis, and the reflog is evidence only
because nobody else writes reasons into it.

Writing objects (blobs, trees, commits) changes nothing anyone sees: objects are
content-addressed and inert until a ref points at them. Moving a ref is the
effect, and it is a compare-and-swap.
"""

import hashlib
import os
import subprocess
import tempfile
from pathlib import Path

IDENTITY = {"name": "eitl-platform", "email": "platform@eitl.invalid", "date": "1970-01-01T00:00:00Z"}
TIMEOUT_S = 30
ZERO = "0" * 40
MAIN = "refs/heads/main"


def branch(profile: str, period: str) -> str:
    """A release candidate's branch: eitl/<profile>/<iso-week>."""
    return f"refs/heads/eitl/{profile}/{period}"


def pull(profile: str, period: str) -> str:
    """Its PR: a commit on the head whose message is the PR's body."""
    return f"refs/pull/eitl/{profile}/{period}"


class GitError(Exception):
    """git refused: the command ran and said no."""


class RevertConflict(Exception):
    """A commit can't be undone on main without undoing something since: refused."""


def _env() -> dict:
    keep = {k: v for k, v in os.environ.items() if k in ("PATH", "TMPDIR", "LANG", "SYSTEMROOT")}
    return keep | {
        "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_TERMINAL_PROMPT": "0",
        "HOME": os.devnull,
        # Command-line configuration outranks the repository's own: no hooks run,
        # whatever a local or included config names.
        "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "core.hooksPath", "GIT_CONFIG_VALUE_0": os.devnull,
        "GIT_AUTHOR_NAME": IDENTITY["name"], "GIT_AUTHOR_EMAIL": IDENTITY["email"],
        "GIT_AUTHOR_DATE": IDENTITY["date"], "GIT_COMMITTER_NAME": IDENTITY["name"],
        "GIT_COMMITTER_EMAIL": IDENTITY["email"], "GIT_COMMITTER_DATE": IDENTITY["date"],
    }


def _run(argv, cwd, data: bytes | None = None, pass_fds=()) -> bytes:
    """Run git inside the repository's own directory, never the caller's cwd."""
    done = subprocess.run(argv, input=data, capture_output=True, env=_env(), cwd=cwd,
                          timeout=TIMEOUT_S, check=False, pass_fds=pass_fds)
    if done.returncode:
        raise GitError(f"git {argv[3] if argv[1] == '--git-dir' else argv[1]} exited {done.returncode}")
    return done.stdout


class Repo:
    def __init__(self, path):
        self.path = Path(path)

    @classmethod
    def init(cls, path) -> "Repo":
        repo = cls(Path(path).resolve())
        repo.path.parent.mkdir(parents=True, exist_ok=True)
        _run(["git", "init", "--bare", "--quiet", "--initial-branch=main", str(repo.path)], repo.path.parent)
        repo.git("config", "core.logAllRefUpdates", "always")  # every ref move is read back
        return repo

    def git(self, *args, data: bytes | None = None) -> str:
        return _run(["git", "--git-dir", str(self.path), *args], self.path, data).decode().strip()


    # -- objects ------------------------------------------------------------------

    def blob(self, data: bytes) -> str:
        sha = hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()  # git's own object id
        if not (self.path / "objects" / sha[:2] / sha[2:]).exists():
            self.git("hash-object", "-w", "--stdin", data=data)
        return sha

    def undo(self, path: str, before: str | None, mine: str | None, now: str | None) -> str | None:
        """One file's content once a commit's change to it (`before` -> `mine`) is
        undone on top of `now`, a three-way merge that keeps every change since;
        None if the file goes. A change since that touches the same lines is a
        RevertConflict."""
        if now == mine:
            return before
        if now == before:
            return now  # undone already
        if None in (before, mine, now):
            raise RevertConflict(f"{path} was added, removed or changed again since")
        blobs = self.read_blobs([before, mine, now])
        with tempfile.TemporaryDirectory() as tmp:
            for name, sha in (("now", now), ("mine", mine), ("before", before)):
                (Path(tmp) / name).write_bytes(blobs[sha])
            done = subprocess.run(["git", "merge-file", "-p", "now", "mine", "before"], capture_output=True,
                                  env=_env(), cwd=tmp, timeout=TIMEOUT_S, check=False)
        if 0 < done.returncode < 128:
            raise RevertConflict(f"{path} changed since in the same place")
        if done.returncode:
            raise GitError(f"git merge-file exited {done.returncode}")
        return self.blob(done.stdout)

    def read_blobs(self, shas) -> dict[str, bytes]:
        """Many blobs in one call."""
        shas = sorted(set(shas))
        out = _run(["git", "--git-dir", str(self.path), "cat-file", "--batch"], self.path,
                   "".join(f"{sha}\n" for sha in shas).encode())
        found, at = {}, 0
        for sha in shas:
            header_end = out.index(b"\n", at)
            _, kind, size = out[at:header_end].decode().split()
            if kind != "blob":
                raise GitError(f"{sha} is a {kind}")
            found[sha] = out[header_end + 1: header_end + 1 + int(size)]
            at = header_end + 1 + int(size) + 1
        return found

    def tree(self, files: dict[str, str]) -> str:
        """A tree from {path: blob sha}, nested directories included."""
        top: dict = {}
        for path, sha in files.items():
            node = top
            *dirs, name = path.split("/")
            for d in dirs:
                node = node.setdefault(d, {})
            node[name] = sha

        def write(node) -> str:
            lines = []
            for name, value in sorted(node.items()):
                if isinstance(value, dict):
                    lines.append(f"040000 tree {write(value)}\t{name}")
                else:
                    lines.append(f"100644 blob {value}\t{name}")
            return self.git("mktree", data=("\n".join(lines) + "\n").encode() if lines else b"")
        return write(top)

    def files(self, treeish: str) -> dict[str, str]:
        """{path: blob sha} of a commit's or tree's files."""
        out = self.git("ls-tree", "-r", "--full-tree", treeish)
        found = {}
        for line in out.splitlines():
            meta, path = line.split("\t", 1)
            found[path] = meta.split()[2]
        return found

    def tree_id(self, commit: str) -> str:
        return self.git("rev-parse", f"{commit}^{{tree}}")

    def commit(self, tree: str, parent: str | None, message: str) -> str:
        return self.git("commit-tree", tree, *(("-p", parent) if parent else ()), "-m", message)

    def message(self, commit: str) -> str:
        return self.git("log", "-1", "--format=%B", commit)

    def parent(self, commit: str) -> str | None:
        line = self.git("log", "-1", "--format=%P", commit)
        return line.split()[0] if line else None

    # -- refs -----------------------------------------------------------------------

    def ref(self, name: str) -> str | None:
        try:
            return self.git("rev-parse", "--verify", "--quiet", name + "^{commit}")
        except GitError:
            return None

    def update(self, name: str, new: str, old: str | None, reason: str, *, hold_fd: int | None = None) -> None:
        """Compare-and-swap: move `name` from `old` (None: it must not exist) to `new`.
        `hold_fd`, a held lock, is passed to git, so a git that outlives its caller
        still holds it until it exits."""
        _run(["git", "--git-dir", str(self.path), "update-ref", "-m", reason, name, new, old or ZERO],
             self.path, pass_fds=(hold_fd,) if hold_fd is not None else ())

    def logged(self, name: str, reason: str) -> str | None:
        """The commit `name` was moved to by an update with this reason, if any:
        read from the ref's log, which git appends before it reports success."""
        log = self.path / "logs" / name
        if not log.is_file():
            return None
        for line in log.read_text().splitlines():
            meta, _, message = line.partition("\t")
            if message == reason:
                return meta.split()[1]
        return None
