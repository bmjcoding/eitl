"""Golden membership: the governed cases every change is judged against.

The membership file lives in the target's repo (`config/eitl/golden.toml`) and
holds references only: case id, strata, policy stamp, stale flag and origin,
never values. The plugin reads it at a ref and has no route to write it; it
changes only by a commit the release builder makes from a governed change.

Governance, as the register enforces it with these pure functions:
- Founding adoption: three distinct people, one of them the expert lead, sign one
  membership, once per profile. Fewer, or no lead, and it never activates.
- Changes after adoption: one case added, retired or re-stamped, proposed by one
  expert and validated by a different one, from a governed membership to exactly
  the result of applying that change.
- Joins: an approved ruling's triggering case joins in that ruling's own commit,
  derived from the ruling, never from a list someone supplies.
- Staleness: a case flagged stale, or whose policy stamp isn't the membership's
  current policy, is excluded from evidence and listed; it never counts toward
  coverage. The expert lead's queue gets them on the first business day of the
  month, to re-stamp or retire (each a change, two people).
"""

import tomllib
from datetime import date, timedelta

from .canonical import digest

FIELDS = ("version", "policy", "cases")
ENTRY = ("case_id", "strata", "policy_stamp", "stale", "origin")
OPS = ("add", "retire", "restamp", "join")
FOUNDING_QUORUM = 3  # distinct people, one of them the expert lead


def membership(doc) -> dict:
    """Exactly the governed fields, cases in case-id order, or ValueError."""
    if not isinstance(doc, dict) or set(doc) != set(FIELDS):
        raise ValueError(f"a membership has exactly {FIELDS}")
    if not isinstance(doc["version"], int) or isinstance(doc["version"], bool) or doc["version"] < 0:
        raise ValueError("version is a non-negative integer")
    if not isinstance(doc["policy"], str) or not doc["policy"]:
        raise ValueError("policy is the current policy stamp")
    cases = []
    for entry in doc["cases"] if isinstance(doc["cases"], list) else [None]:
        if not isinstance(entry, dict) or set(entry) != set(ENTRY) or not isinstance(entry["stale"], bool):
            raise ValueError(f"a golden case has exactly {ENTRY}")
        if not all(isinstance(entry[k], str) and entry[k] for k in ("case_id", "policy_stamp", "origin")):
            raise ValueError("case id, policy stamp and origin are text")
        if not isinstance(entry["strata"], dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in entry["strata"].items()):
            raise ValueError("strata map dimensions to values")
        cases.append(dict(entry))
    ids = [c["case_id"] for c in cases]
    if len(set(ids)) != len(ids):
        raise ValueError("a case is a member once")
    return {"version": doc["version"], "policy": doc["policy"],
            "cases": sorted(cases, key=lambda c: c["case_id"])}


def parse(text: str) -> dict:
    return membership(tomllib.loads(text))


def render(m: dict) -> str:
    """The membership file, from a governed membership. parse(render(m)) == m."""
    m = membership(m)

    def s(v):
        return '"' + v.replace("\\", "\\\\").replace('"', '\\"') + '"'
    lines = ["# Golden membership: references only, never values. Changed only by a",
             "# governed change shipped through a release.",
             f"version = {m['version']}", f"policy = {s(m['policy'])}", ""]
    for c in m["cases"]:
        strata = ", ".join(f"{k} = {s(v)}" for k, v in sorted(c["strata"].items()))
        lines += ["[[cases]]", f"case_id = {s(c['case_id'])}", f"strata = {{ {strata} }}",
                  f"policy_stamp = {s(c['policy_stamp'])}", f"stale = {'true' if c['stale'] else 'false'}",
                  f"origin = {s(c['origin'])}", ""]
    return "\n".join(lines)


def is_stale(entry: dict, m: dict) -> bool:
    return entry["stale"] or entry["policy_stamp"] != m["policy"]


def split(m: dict) -> tuple[list[str], list[str]]:
    """(non-stale case ids, stale case ids)."""
    return ([c["case_id"] for c in m["cases"] if not is_stale(c, m)],
            [c["case_id"] for c in m["cases"] if is_stale(c, m)])


def apply(m: dict, change: dict) -> dict:
    """The membership after one change: add, retire, restamp, or a ruling's join."""
    m = membership(m)
    op, case = change["op"], change["case_id"]
    found = [c for c in m["cases"] if c["case_id"] == case]
    if op not in OPS or bool(found) != (op in ("retire", "restamp")):
        raise ValueError(f"can't {op} {case} here")
    others = [c for c in m["cases"] if c["case_id"] != case]
    if op == "retire":
        cases = others
    elif op == "restamp":
        cases = others + [found[0] | {"policy_stamp": m["policy"], "stale": False}]
    else:
        origin = f"ruling:{change['ruling_id']}" if op == "join" else f"proposal:{change['proposal']}"
        cases = others + [{"case_id": case, "strata": dict(change["strata"]), "policy_stamp": m["policy"],
                           "stale": False, "origin": origin}]
    return membership({"version": m["version"] + 1, "policy": m["policy"], "cases": cases})


def first_business_day(year: int, month: int) -> date:
    day = date(year, month, 1)
    while day.weekday() >= 5:
        day += timedelta(days=1)
    return day


def staleness_queue(m: dict, on: date) -> dict:
    """The expert lead's monthly queue: every stale case, filled on the first
    business day of the month (before it, last month's queue stands)."""
    due = first_business_day(on.year, on.month)
    if on < due:
        last = on.replace(day=1) - timedelta(days=1)
        due = first_business_day(last.year, last.month)
    return {"due": due.isoformat(), "membership": digest(membership(m)), "cases": split(m)[1]}
