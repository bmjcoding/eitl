"""Sessions: pure pieces the register and the session assistant share.

A session is anchored to one case, one field and one expert, and lives in the
register as insert-only turns (eitl.register). This module holds what needs no
storage and no I/O: triage routing over the profile's vocabulary, scope
coverage, the conflict review, the statement rule, and the session assistant's
tools.

The tools are pure functions over a `Snapshot`, the data the register hands the
assistant for one request: the redacted case view, the approved rulings in
scope, the behaviour-defining artifacts at the session's base, and the stored
draft patch. A tool gets no plugin, no executor, no file system and no network,
so the assistant can't execute anything: by construction, not by promise.
`edit_file` returns a new draft; storing it is a register command, which
refuses it until the expert has confirmed the restated ruling. Every tool's
output is bounded: reads come a page at a time, long lines are cut, and search
stops at its limit.
"""

import inspect
from dataclasses import dataclass

from .canonical import digest

# Rulings in force: approved, and not reverted or superseded.
APPROVED = ("validated", "in_release_candidate", "expedited", "merged")
_SHIPPING = {"validated": "validated, not yet shipped", "in_release_candidate": "in the release candidate, "
             "not yet merged", "expedited": "expedited, not yet merged", "merged": "merged"}
MAX_PATCH_BYTES = 64 * 1024
MAX_STATEMENT = 500  # characters in a ruling's statement
PAGE_LINES = 200  # lines read_file returns at a time
MAX_LINE = 300  # characters of any one line a tool returns
MAX_MATCHES = 50


class ToolError(Exception):
    """A tool refused its input; the message goes back to the model."""


# -- triage ------------------------------------------------------------------------------


def route_of(rule: dict) -> str:
    """A rule's route: its artifact, and for a ruling its patch kinds. Identical
    routes coalesce; any difference in artifact or patch kinds is a different route."""
    if rule["artifact"] == "ruling":
        return "ruling:" + ",".join(sorted(rule["patch_kinds"]))
    return rule["artifact"]


def patch_kinds(route: str | None) -> set[str]:
    """The patch kinds a resolved route allows; empty for anything but a ruling."""
    return set(route.split(":", 1)[1].split(",")) if route and route.startswith("ruling:") else set()


def triage(vocabulary: dict, verdict: str, cause: str) -> dict:
    """Classify with the profile's vocabulary, evaluating every routing rule, not
    the first match. One distinct route resolves; none, or several, is
    clarification_required and creates nothing until the expert resolves it."""
    if verdict not in vocabulary["verdicts"] or cause not in vocabulary["causes"]:
        raise ValueError("verdict and cause come from the profile's vocabulary")
    matching = [r for r in vocabulary["routing"]
                if verdict in r["verdicts"] and cause in r.get("causes", [cause])]
    routes = sorted({route_of(r) for r in matching})
    return {"candidate_routes": routes, "triage": {
        "verdict": verdict, "cause": cause, "matching_rules": [r["id"] for r in matching],
        "resolved_route": routes[0] if len(routes) == 1 else None}}


# -- scope -------------------------------------------------------------------------------


def covers(scope: dict, view: dict) -> bool:
    """Does a ruling's scope cover a case? Every dimension it names must hold the
    case's value (the register refuses a view that doesn't show every dimension)."""
    return all(view.get(dimension) in values for dimension, values in scope.items())


def overlaps(a: dict, b: dict) -> bool:
    """Could one case fall in both scopes? A dimension one of them leaves open
    overlaps everything."""
    return all(set(a[d]) & set(b[d]) for d in set(a) & set(b))


def statement(text) -> str | None:
    """A ruling's statement, its spaces normalised: one line, not empty, at most
    MAX_STATEMENT characters, ending in a full stop, question or exclamation mark.
    Sentences aren't counted: "U.S." and "500.50" are fine."""
    if not isinstance(text, str) or "\n" in text or "\r" in text:
        return None
    text = " ".join(text.split())
    return text if 1 < len(text) <= MAX_STATEMENT and text[-1] in ".!?" else None


def conflict_review(base_ref: str, scope: dict, artifacts: dict, approved: list[dict]) -> dict:
    """The MVP conflict review, conservative and advisory: every approved ruling
    of the profile, validated and not yet shipped included, is checked, and every
    one whose scope overlaps the draft's is a possible conflict, named with its
    statement, whichever files it changed (a rule and a prompt can contradict
    each other). The artifacts are the behaviour-defining files read at the
    pinned candidate base, recorded with their digests. It never blocks; whether
    a possible conflict is a real one is for the expert and the validator."""
    findings = []
    for r in approved:
        if overlaps(r["scope"], scope):
            where = "; ".join(f"{d} {', '.join(v)}" for d, v in sorted(r["scope"].items())) or "every case"
            changed = ", ".join(sorted(set(r["paths"]))) or "nothing"
            findings.append(f"{r['id']} ({_SHIPPING[r['state']]}) says “{r['statement']}” for {where} "
                            f"(it changes {changed}): a possible conflict")
    return {"base_commit": base_ref, "rulings_checked": [r["id"] for r in approved],
            "artifacts_checked": [f"{path} {a['digest']}" for path, a in sorted(artifacts.items())],
            "findings": findings}


def ruling_patches(drafts: list[dict]) -> list[dict]:
    """A ruling's patch references for draft patches: kind, path and the digest of
    exactly what the plugin's check applies."""
    return [{"kind": p["kind"], "path": p["path"],
             "digest": digest({k: p[k] for k in ("path", "base_digest", "content")})} for p in drafts]


# -- the session assistant's tools ---------------------------------------------------------


@dataclass(frozen=True)
class Snapshot:
    view: dict  # the redacted case view, as loaded at the session's start
    rulings: list  # approved rulings whose scope covers the case: {id, state, statement, scope}
    artifacts: dict  # {path: {digest, kind, text}}: behaviour-defining files at the base
    patches: list  # the stored draft: [{kind, path, base_digest, content}]

    def files(self) -> dict[str, str]:
        """The workspace, rebuilt from the base and the stored draft; nothing else."""
        return {p: a["text"] for p, a in self.artifacts.items()} | {p["path"]: p["content"] for p in self.patches}


def _cut(line: str) -> str:
    return line if len(line) <= MAX_LINE else line[:MAX_LINE] + "…"


def read_file(s: Snapshot, path: str, from_line: str = "1"):
    """A page of a file: PAGE_LINES lines from `from_line`, each cut at MAX_LINE."""
    files = s.files()
    if path not in files:
        raise ToolError(f"no readable file {path!r}; readable: {', '.join(sorted(files))}")
    if not (from_line.isascii() and from_line.isdigit()) or int(from_line) < 1:
        raise ToolError("from_line is a line number, from 1")
    start, lines = int(from_line), files[path].splitlines()
    page = lines[start - 1:start - 1 + PAGE_LINES]
    following = start + len(page)
    return {"path": path, "from_line": start, "lines": len(lines), "text": "\n".join(_cut(x) for x in page),
            "next": str(following) if following <= len(lines) else None}


def search(s: Snapshot, text: str):
    """Lines containing `text`, found match by match (never by splitting whole
    files), stopping at MAX_MATCHES."""
    if not text or "\n" in text:
        raise ToolError("search for some text on one line")
    matches = []
    for path, body in sorted(s.files().items()):
        at, line, counted = 0, 1, 0
        while (hit := body.find(text, at)) != -1:
            start = body.rfind("\n", 0, hit) + 1
            end = body.find("\n", hit)
            end = len(body) if end == -1 else end
            line += body.count("\n", counted, start)
            counted, at = start, end + 1
            matches.append({"path": path, "line": line, "text": _cut(body[start:end])})
            if len(matches) == MAX_MATCHES:
                return {"matches": matches, "more": True}
    return {"matches": matches}


def edit_file(s: Snapshot, path: str, old: str, new: str):
    """A draft patch: replace `old`, which must occur exactly once, with `new`.
    The patch is the whole new file against the base file's digest."""
    if path not in s.artifacts:
        raise ToolError(f"no editable file {path!r}")
    current = s.files()[path]
    if not isinstance(old, str) or not old or not isinstance(new, str) or current.count(old) != 1:
        raise ToolError("`old` must occur exactly once in the file")
    content = current.replace(old, new)
    if len(content.encode()) > MAX_PATCH_BYTES:
        raise ToolError("the file would be too large")
    base = s.artifacts[path]
    others = [p for p in s.patches if p["path"] != path]
    mine = [] if content == base["text"] else [
        {"kind": base["kind"], "path": path, "base_digest": base["digest"], "content": content}]
    return {"patches": sorted(others + mine, key=lambda p: p["path"])}


def get_case_view(s: Snapshot):
    return s.view


def list_rulings_in_scope(s: Snapshot):
    return {"rulings": s.rulings}


TOOLS = {
    "read_file": (read_file, f"Read a behaviour-defining file in the session's workspace, {PAGE_LINES} "
                             "lines at a time; ask again from `next` for more.",
                  {"path": "the file's path", "from_line": "optional: the line to start at, default 1"}),
    "search": (search, "Find lines containing some text across the workspace's files.",
               {"text": "the text to find"}),
    "edit_file": (edit_file, "Draft a patch: replace text that occurs exactly once in a file. Only "
                             "after the expert has confirmed the restated ruling.",
                  {"path": "the file's path", "old": "the exact text to replace", "new": "its replacement"}),
    "get_case_view": (get_case_view, "The case's redacted view and grades.", {}),
    "list_rulings_in_scope": (list_rulings_in_scope, "Approved rulings whose scope covers this case.", {}),
}


def run_tool(s: Snapshot, name, arguments) -> dict:
    """Run one tool by name, with text arguments it declares. Anything else is a
    recorded refusal: there is no other tool."""
    if not isinstance(name, str) or name not in TOOLS:
        return {"error": f"no tool {name!r}"[:200]}
    function, _, fields = TOOLS[name]
    required = {p.name for p in inspect.signature(function).parameters.values()
                if p.default is inspect.Parameter.empty} - {"s"}
    if (not isinstance(arguments, dict) or not required <= set(arguments) <= set(fields)
            or not all(isinstance(v, str) for v in arguments.values())):
        return {"error": f"{name} takes text arguments: {', '.join(fields) or 'none'}"}
    try:
        return {"result": function(s, **arguments)}
    except ToolError as exc:
        return {"error": str(exc)[:500]}  # an error never echoes a whole argument back
