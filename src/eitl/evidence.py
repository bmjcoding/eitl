"""Evidence: the evaluation policy, baselines, classification, the noise floor,
the tripwire, the reviewer, and the evidence gate.

Execution and grading are separate records. A grading record says, per case,
repeat and criterion, pass, fail or undecided; only pass and fail count, so an
attempt that errored, timed out or whose result was lost counts neither way.
Classification is a pure function of those results, so the gate recomputes it
from the grading records a subject pins instead of trusting anyone's summary.

Undecided blocks. The gate enumerates the whole required plan (every non-stale
golden case and the triggering case, times every required criterion) and any
pair it can't classify, any record it can't resolve, and any effect behind the
evidence that is still started or unknown makes the answer undecided.
"""

import json
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from fractions import Fraction

from .canonical import digest
from .gates import ENGINEERING, FULL_RUN, Decision, GateResult
from .golden import split
from .providers import ModelProvider, ModelRequest
from .sessions import ruling_patches

# The spec's proposed default rule. A profile ratifies it by naming it
# (evaluation.k_rule); the thresholds themselves live here, not in profiles.
K_RULE = "eitl-v0.1"
DETERMINISM_REPEATS = 3  # identical baseline repeats that support k = 1
K_START, K_EXTENDED = 5, 10
CLASSIFIES_AT = {K_START: 3, K_EXTENDED: 4}  # a pass difference this large classifies
UNCHANGED_MAX_DIFF = 1
UNCHANGED_HIGH = {K_START: 4, K_EXTENDED: 9}  # both arms at least this many passes...
UNCHANGED_LOW = 1  # ...or both at most this many

IMPROVEMENT, REGRESSION, UNCHANGED, UNDECIDED = "improvement", "regression", "unchanged", "undecided"
ROLES = ("required", "diagnostic", "invariant")
CRITERION_FIELDS = ("id", "role", "definition", "evidence", "scope", "acceptance", "repeats",
                    "min_cases")
POLICY_FIELDS = ("version", "k_rule", "tripwire_outcome", "tripwire_max_shift_pct",
                 "max_evidence_age_days", "criteria")
PENDING = "pending"  # a definition that doesn't resolve yet; it can't establish readiness
TRIPWIRE_REVIEW_REQUIRED = "the tripwire tripped: pending the expert lead's review"
REUSE_UNAVAILABLE = "reuse unavailable: dependencies not demonstrated"


def record(kind: str, body: dict) -> dict:
    """A content-addressed record, in the same shape the plugin's store uses."""
    body = {"kind": kind, **{k: v for k, v in body.items() if k not in ("id", "kind")}}
    return {"id": digest(body), **body}


def record_id_ok(rec: Mapping) -> bool:
    return isinstance(rec, Mapping) and rec.get("id") == digest(
        {k: v for k, v in rec.items() if k != "id"})


# -- the evaluation policy -----------------------------------------------------


@dataclass(frozen=True)
class Policy:
    version: str
    k_rule: str
    criteria: tuple[dict, ...]
    tripwire_outcome: str  # the graded field whose outcome mix the tripwire watches
    tripwire_max_shift_pct: int
    max_evidence_age_days: int
    document: dict

    @classmethod
    def from_document(cls, doc) -> "Policy":
        if not isinstance(doc, Mapping) or set(doc) != set(POLICY_FIELDS):
            raise ValueError(f"an evaluation policy declares exactly {POLICY_FIELDS}")
        criteria = tuple(doc.get("criteria", ()))
        for c in criteria:
            if not isinstance(c, Mapping) or set(c) != set(CRITERION_FIELDS):
                raise ValueError(f"a criterion declares exactly {CRITERION_FIELDS}")
            if c["role"] not in ROLES:
                raise ValueError(f"criterion {c['id']}: role is one of {ROLES}")
        return cls(doc["version"], doc["k_rule"], criteria, doc["tripwire_outcome"],
                   doc["tripwire_max_shift_pct"], doc["max_evidence_age_days"], dict(doc))

    @property
    def digest(self) -> str:
        return digest(self.document)

    @property
    def required(self) -> tuple[dict, ...]:
        return tuple(c for c in self.criteria if c["role"] == "required")

    def readiness_errors(self) -> list[str]:
        errors = []
        if self.k_rule != K_RULE:
            errors.append(f"the profile ratifies {self.k_rule!r}, not {K_RULE!r}")
        if not self.required:
            errors.append("no required criterion")
        for c in self.required:
            if not isinstance(c["definition"], str) or c["definition"].startswith(PENDING):
                errors.append(f"criterion {c['id']}: definition is a placeholder")
            if not isinstance(c["repeats"], int) or c["repeats"] < 1:
                errors.append(f"criterion {c['id']}: repeats per arm must be at least 1")
        return errors

    def start_repeats(self) -> int:
        return max(c["repeats"] for c in self.required)


EMPTY_PATCH_SET = record("patch_set", {"patches": []})  # the reference arm runs no patches

# -- classification ------------------------------------------------------------


def classify(base: list, cand: list) -> tuple[str, int | None]:
    """One quality class for one criterion on one case, and the k to extend to.

    `base` and `cand` hold one entry per attempt: True (pass), False (fail) or
    None (counts neither way). Three identical baseline repeats support (never
    prove) determinism, so they allow k = 1 when the candidate doesn't
    contradict it; otherwise k = 5 per arm, then both arms extended to k = 10,
    then undecided.
    """
    b = [r for r in base if r is not None]
    c = [r for r in cand if r is not None]
    if len(b) >= DETERMINISM_REPEATS and len(set(b)) == 1 and c and len(set(c)) == 1:
        return _compare(int(c[0]) - int(b[0]), 1), None
    for k in (K_START, K_EXTENDED):
        if len(b) < k or len(c) < k:
            return UNDECIDED, k
        passes_b, passes_c = sum(b[:k]), sum(c[:k])
        if abs(passes_c - passes_b) >= CLASSIFIES_AT[k]:
            return _compare(passes_c - passes_b, 1), None
        if abs(passes_c - passes_b) <= UNCHANGED_MAX_DIFF and (
                min(passes_b, passes_c) >= UNCHANGED_HIGH[k]
                or max(passes_b, passes_c) <= UNCHANGED_LOW):
            return UNCHANGED, None
    return UNDECIDED, None


def _compare(diff: int, threshold: int) -> str:
    if diff >= threshold:
        return IMPROVEMENT
    if diff <= -threshold:
        return REGRESSION
    return UNCHANGED


def candidate_repeats(base: dict, cases, criteria, start: int) -> int:
    """k = 1 for the candidate when three identical baseline repeats support
    determinism for every planned pair; otherwise the policy's start. Either
    way, an undecided pair is extended afterwards."""
    for case in cases:
        for c in criteria:
            counted = [r for r in base.get((case, c), []) if r is not None]
            if len(counted) < DETERMINISM_REPEATS or len(set(counted)) != 1:
                return start
    return 1


def results_by_pair(gradings: list[dict]) -> dict[tuple[str, str], list]:
    """{(case, criterion): [True | False | None per attempt]} across an arm's gradings."""
    out = defaultdict(list)
    for grading in gradings:
        for r in sorted(grading["results"], key=lambda r: (r["case_id"], r["field"], r["repeat"])):
            out[(r["case_id"], r["field"])].append(
                {"pass": True, "fail": False}.get(r["result"]))
    return out


def classify_plan(cases, criteria, base: dict, cand: dict) -> dict[tuple[str, str], tuple]:
    """Every (case, criterion) in the plan, whether or not any grading mentions it."""
    return {(case, c): classify(base.get((case, c), []), cand.get((case, c), []))
            for case in cases for c in criteria}


def noise_floor(first: dict, second: dict, criteria) -> dict:
    """The reference against itself. A criterion that classifies anything but
    unchanged or undecided has flipped beyond the rule and is unstable."""
    report = {}
    for c in criteria:
        cases = sorted({case for case, crit in first | second if crit == c})
        classes = [classify(first.get((case, c), []), second.get((case, c), []))[0]
                   for case in cases]
        flips = sum(cls in (IMPROVEMENT, REGRESSION) for cls in classes)
        report[c] = {"cases": len(cases), "flips": flips,
                     "undecided": classes.count(UNDECIDED), "unstable": flips > 0}
    return report


def tripwire(base: Mapping[str, Mapping[str, int]], cand: Mapping[str, Mapping[str, int]],
             max_shift_pct: int) -> dict:
    """Movement of the outcome mix, with every case weighted equally.

    `base` and `cand` map case -> {outcome: attempts}. Each case present in both
    arms counts once, its weight split over its own attempts, so a case that
    happened to run more repeats doesn't count more. The shift is the largest
    change in any outcome's share; the denominator is the number of matched
    cases. Past the profile's threshold it trips. With nothing to compare, it
    trips too: a person looks.
    """
    cases = sorted(c for c in set(base) & set(cand) if sum(base[c].values()) and sum(cand[c].values()))
    if not cases:
        return {"cases": 0, "shift_bp": None, "tripped": True}
    outcomes = {o for c in cases for o in (*base[c], *cand[c])}

    def share(arm, outcome):
        return sum(Fraction(arm[c].get(outcome, 0), sum(arm[c].values())) for c in cases) / len(cases)
    shift = max(abs(share(cand, o) - share(base, o)) for o in outcomes)
    return {"cases": len(cases), "shift_bp": int(shift * 10_000), "tripped": shift * 100 > max_shift_pct}


# -- baselines and evaluation records -------------------------------------------


def baseline_compatibility(*, execution_digest: str, case_ids, policy: Policy, answer_key_ref: str,
                           grader_version: str) -> str:
    """What a completed baseline must share to be reused: the same reference
    execution, cases, grading criteria, expected answers and grader."""
    return digest({"execution_digest": execution_digest, "case_ids": sorted(case_ids),
                   "policy": policy.digest, "answer_key_ref": answer_key_ref,
                   "grader_version": grader_version})


def arm_record(kind: str, *, check: dict, operations: list[dict], gradings: list[dict],
               policy: Policy, case_ids, source_effects: list[str]) -> dict:
    """A baseline (EITL-26) or candidate arm: the execution, every attempt with
    its outcome, how it was graded, and the effects that produced it. Its id is
    the digest of all of that, so two evaluations with different grading
    criteria never share an id. Each operation appears once, graded once:
    repeats are distinct executions, never the same one counted again."""
    if kind not in ("baseline", "candidate"):
        raise ValueError(kind)
    op_ids = [o["operation_id"] for o in operations]
    if (len(set(op_ids)) != len(op_ids) or len({g["id"] for g in gradings}) != len(gradings)
            or sorted(g["operation_id"] for g in gradings) != sorted(op_ids)):
        raise ValueError("an arm grades each of its operations exactly once")
    refs = {g["answer_key_ref"] for g in gradings}
    graders = {g["grader_version"] for g in gradings}
    if len(refs) != 1 or len(graders) != 1:
        raise ValueError("an arm is graded against one answer key by one grader")
    body = {
        "reference": {"check_id": check["id"], "execution_digest": check["execution_digest"],
                      "source_ref": check["candidate_ref"]},
        "case_ids": sorted(case_ids),
        "answer_key_ref": refs.pop(),
        "expected_revisions": expected_revisions(gradings),
        "grader_version": graders.pop(),
        "policy": {"version": policy.version, "digest": policy.digest},
        "operation_record_ids": [o["id"] for o in operations],
        "grading_ids": [g["id"] for g in gradings],
        "source_effects": sorted(source_effects),
        "reuse": [r for o in operations for r in o["reuse"]],
        "attempts": [{"operation_id": o["operation_id"], "case_id": a["case_id"],
                      "repeat": a["repeat"], "status": a["status"],
                      "inputs_digest": a.get("inputs_digest")}
                     for o in operations for a in o["attempts"]],
    }
    if kind == "baseline":
        body["compatibility"] = baseline_compatibility(
            execution_digest=check["execution_digest"], case_ids=case_ids, policy=policy,
            answer_key_ref=body["answer_key_ref"], grader_version=body["grader_version"])
    return record(kind, body)


def expected_revisions(gradings: list[dict]) -> dict:
    """case -> {rev_id, content_hash} of the expected answers the gradings used."""
    merged = {}
    for g in gradings:
        for case, rev in g["expected_revisions"].items():
            if merged.setdefault(case, rev) != rev:
                raise ValueError(f"{case} was graded against two expected answers")
    return merged


def arm_results(arm: dict, gradings: list[dict]) -> dict[tuple[str, str], list]:
    """{(case, criterion): results}, one per distinct execution.

    Every row must belong to an attempt the arm records, and counts only if
    that attempt succeeded. A row repeated (the same operation, case, repeat
    and criterion, under any grading) is refused, so regrading never adds a
    repeat.
    """
    attempts = {(a["operation_id"], a["case_id"], a["repeat"]): a["status"] for a in arm["attempts"]}
    seen, out = set(), defaultdict(list)
    for g in gradings:
        for r in sorted(g["results"], key=lambda r: (r["case_id"], r["field"], r["repeat"])):
            execution = (g["operation_id"], r["case_id"], r["repeat"])
            if (*execution, r["field"]) in seen or execution not in attempts:
                raise ValueError("a grading row is repeated or has no recorded attempt")
            seen.add((*execution, r["field"]))
            ok = attempts[execution] == "succeeded"
            out[(r["case_id"], r["field"])].append({"pass": True, "fail": False}.get(r["result"]) if ok
                                                   else None)
    return out


def bound_arm(source, need, arm: Mapping, kind: str, check: Mapping, policy: "Policy | None" = None) -> list[dict]:
    """An arm as its receipts make it, never as it summarises itself: every
    operation it names was submitted through a recorded effect whose request names
    the arm's check and kind, and ran exactly the attempts that request planned;
    the arm's reference, attempts and source effects are exactly what those
    operations and submissions give; every operation is graded exactly once, from
    its own execution evidence. Returns the gradings. Shared by every gate that
    reads arms: a ruling's evaluation, a release's full run, an engineering run.

    A candidate arm ran this comparison's own `check`, nothing else. A baseline may
    be a completed one reused: its operations are bound to the passing check they
    were really submitted for, which must be the same execution as `check` (a
    patch-free check of the same tree, runtime, configuration and model route),
    and the arm must be compatible as documented (baseline_compatibility: the same
    execution, its true cases, its grader and answer key, and, when given, this
    comparison's policy). Relabelling an arm changes none of what is checked."""
    own = check
    if kind == "baseline":
        own = need(arm["reference"]["check_id"], "check")
        if (not own.get("passed") or own.get("patch_digests") or own.get("execution_digest") != check["execution_digest"]
                or own.get("candidate_ref") != check["candidate_ref"]):
            raise _Undecided("the baseline wasn't run from a passing check of this comparison's execution")
    operations = [need(o, "operation") for o in arm["operation_record_ids"]]
    ops = [o["operation_id"] for o in operations]
    submitted = source.submitted(ops)
    if len(set(ops)) != len(ops) or set(submitted) != set(ops) or not ops:
        raise _Undecided(f"the {kind} arm's operations aren't each submitted once through a recorded effect")
    for o in operations:
        request = submitted[o["operation_id"]]["request"] or {}
        if (request.get("check_id") != own["id"] or request.get("kind") != SUBMITTED_AS[kind]
                or sorted((a["case_id"], a["repeat"]) for a in o["attempts"])
                != sorted((c, r) for c in request.get("case_ids", []) for r in range(request.get("repeats", 0)))):
            raise _Undecided(f"a {kind} operation wasn't submitted for this arm's check, or ran other attempts")
    gradings = [need(g, "grading") for g in arm["grading_ids"]]
    evidence = {o["operation_id"]: o["evidence_id"] for o in operations}
    if (arm["reference"] != {"check_id": own["id"], "execution_digest": own["execution_digest"],
                             "source_ref": own["candidate_ref"]}
            or arm["attempts"] != [{"operation_id": o["operation_id"], "case_id": a["case_id"], "repeat": a["repeat"],
                                    "status": a["status"], "inputs_digest": a.get("inputs_digest")}
                                   for o in operations for a in o["attempts"]]
            or arm["source_effects"] != sorted(s["key"] for s in submitted.values())
            or sorted(g["operation_id"] for g in gradings) != sorted(ops)
            or any(g["evidence_id"] != evidence[g["operation_id"]] for g in gradings)):
        raise _Undecided(f"the {kind} arm isn't what its operations, submissions and gradings give")
    if kind == "baseline" and own["id"] != check["id"] and not _compatible(arm, gradings, check, policy):
        raise _Undecided("the reused baseline isn't compatible with this comparison")
    return gradings


def _compatible(arm: Mapping, gradings: list[dict], check: Mapping, policy) -> bool:
    """A reused baseline is what its compatibility says, for this comparison: its
    cases are the cases it attempted, its answer key and grader are its gradings',
    and its compatibility is recomputed from those, this comparison's execution and
    (when given) this comparison's policy."""
    if (set(arm["case_ids"]) != {a["case_id"] for a in arm["attempts"]}
            or {g["answer_key_ref"] for g in gradings} != {arm["answer_key_ref"]}
            or {g["grader_version"] for g in gradings} != {arm["grader_version"]}
            or (policy is not None and arm["policy"] != {"version": policy.version, "digest": policy.digest})):
        return False
    return arm.get("compatibility") == digest({
        "execution_digest": check["execution_digest"], "case_ids": sorted(arm["case_ids"]),
        "policy": arm["policy"]["digest"], "answer_key_ref": arm["answer_key_ref"],
        "grader_version": arm["grader_version"]})


SUBMITTED_AS = {"baseline": "baseline", "candidate": "dry_run"}


def case_outcomes(arm: dict, gradings: list[dict], field: str) -> dict[str, dict[str, int]]:
    """case -> {outcome: attempts}, from the graded field, successful attempts only."""
    ok = {(a["operation_id"], a["case_id"], a["repeat"]) for a in arm["attempts"]
          if a["status"] == "succeeded"}
    out = defaultdict(lambda: defaultdict(int))
    for g in gradings:
        for r in g["results"]:
            if (r["field"] == field and r["actual_value"] is not None
                    and (g["operation_id"], r["case_id"], r["repeat"]) in ok):
                out[r["case_id"]][r["actual_value"]] += 1
    return {c: dict(v) for c, v in out.items()}


def regression_facts(case_id: str, crits, pairs, gradings: list[dict], *, ruling_id: str,
                     statement: str, scope: dict, strata: dict) -> dict:
    """What the reviewer sees for one case's regression: the delta, the expected
    answer's lineage and the ruling's scope. Enums and ids only."""
    rows = [r for g in gradings for r in g["results"] if r["case_id"] == case_id]
    delta = {}
    for crit in crits:
        mine = [r for r in rows if r["field"] == crit]
        expected = next((r["expected_value"] for r in mine if r["expected_value"] is not None), None)
        candidate = [r["actual_value"] for r in mine if r["actual_value"] is not None]
        delta[crit] = {"expected": expected,
                       "candidate": max(sorted(set(candidate)), key=candidate.count) if candidate else None}
    rev = next((r["rev_id"] for r in rows if r["rev_id"]), None)
    return {"case_id": case_id, "criteria": sorted(crits), "delta": delta, "rev_id": rev,
            "ruling_id": ruling_id, "statement": statement, "scope": scope, "strata": strata,
            "classes": {c: pairs[(case_id, c)][0] for c in sorted(crits)}}


# -- the reviewer ----------------------------------------------------------------

LABELS = ("intended", "real", "cannot_judge")
WITHHELD, MISSING = "withheld", "missing"
CITATIONS = ("delta", "lineage", "scope")


class Reviewer:
    """An LLM judge behind ModelProvider. Advisory: labels never replace a signature.

    Each regression is labelled intended, real or cannot_judge, citing the
    delta, the expected answer's lineage and the ruling's scope. Anything else
    (no answer, unparseable, a missing citation) is `missing`, which blocks.
    """

    def __init__(self, provider: ModelProvider, *, model: str, prompt: str, version: str):
        self._provider, self._model, self._prompt = provider, model, prompt
        self.binding = {"model": model, "prompt_digest": digest(prompt), "version": version}

    def label(self, regression: dict) -> dict:
        try:
            response = self._provider.complete(ModelRequest(
                model=self._model, system=self._prompt,
                prompt=json.dumps(regression, sort_keys=True), max_output_tokens=256))
            answer = json.loads(response.text)
            cites = answer["cites"]
            if answer["label"] in LABELS and all(
                    isinstance(cites.get(k), str) and cites[k].strip() for k in CITATIONS):
                return {"label": answer["label"], "cites": {k: cites[k] for k in CITATIONS}}
        except Exception:  # noqa: BLE001 - any failure is a missing label, never a pass
            pass
        return {"label": MISSING, "cites": {}}


def qualify(reviewer: Reviewer, labelled: list[tuple[dict, str]]) -> dict:
    """Evaluate the judge against expert-labelled regressions. It qualifies only
    with zero real-called-intended errors and no missing labels."""
    real_called_intended = missing = agreed = 0
    for regression, expert in labelled:
        got = reviewer.label(regression)["label"]
        real_called_intended += expert == "real" and got == "intended"
        missing += got == MISSING
        agreed += got == expert
    return record("reviewer_qualification", {
        "reviewer": reviewer.binding, "set_digest": digest([[r, e] for r, e in labelled]),
        "labelled": len(labelled), "agreed": agreed,
        "real_called_intended": real_called_intended, "missing": missing,
        "passed": bool(labelled) and real_called_intended == 0 and missing == 0,
    })


def review(reviewer: Reviewer, regressions: list[dict], qualification: dict | None, *,
           ruling_id: str, baseline_id: str, candidate_evidence_id: str) -> dict:
    """Labels are shown only when a passing evaluation is bound to this exact
    judge (model, prompt and version); otherwise they are withheld, and the
    judge isn't asked."""
    shown = bool(qualification and qualification.get("passed")
                 and qualification.get("reviewer") == reviewer.binding)
    labels = [{**r, **(reviewer.label(r) if shown else {"label": WITHHELD, "cites": {}})}
              for r in regressions]
    return record("reviewer", {
        "ruling_id": ruling_id, "baseline_id": baseline_id,
        "candidate_evidence_id": candidate_evidence_id, "reviewer": reviewer.binding,
        "qualification_id": qualification["id"] if qualification else None,
        "shown": shown, "labels": labels,
    })


# -- golden rewrites -----------------------------------------------------------


def revision_manifest(*, ruling_id: str, regressions: list[dict], old: dict, new_content_hash: str,
                      evaluation_id: str, policy_version: str, label: str) -> dict:
    """The proposed expected-value revision both signers sign, before it exists.

    One manifest is one case's complete replacement: `regressions` names the
    case and every criterion that regressed there. The register refuses a
    batch, a criterion set that isn't the complete regressed set, an old
    revision that isn't the one this evaluation graded against, and any label
    other than intended, which it derives from this evaluation's own reviewer
    and adjudication records rather than taking from the manifest.
    """
    return record("revision_manifest", {
        "ruling_id": ruling_id, "regressions": regressions, "old": old,
        "new_content_hash": new_content_hash, "evaluation_id": evaluation_id,
        "policy_version": policy_version, "label": label,
    })


# -- the evidence gate ---------------------------------------------------------


class EvidenceSource:
    """What the gate reads, inside the register's own transaction."""

    def record(self, record_id: str, kind: str) -> dict | None: ...
    def profile_document(self, name: str, version: int) -> dict | None: ...
    def ruling_content(self, ruling_id: str, version: int) -> dict | None: ...
    def revision(self, rev_id: str, content_hash: str) -> dict | None:
        """The materialised revision, its manifest, and who signed it."""
    def grading_for(self, operation_id: str, answer_key_ref: str) -> dict | None:
        """A grading of this operation against this answer key, if one was recorded."""
    def tripwire_cleared(self, subject_id: str) -> bool: ...
    def unsettled_effects(self, workflow_id: str) -> list[str]: ...
    def submissions(self, operation_ids) -> dict[str, str]: ...
    def submitted(self, operation_ids) -> dict[str, dict]:
        """{operation id: {key, request}} of the recorded effects that submitted them."""
    def unsettled_under(self, keys) -> list[str]: ...
    def golden_governed(self, profile: str, membership_digest: str) -> bool:
        """Founding-adopted, or reached from it only by governed changes."""
    def release_candidate(self, profile: str, period: str):
        """The candidate as the register decided it (main, items, head)."""
    def now(self) -> datetime: ...


class EvidenceGate:
    """Resolves the ids a subject pins and recomputes everything from them.

    A ruling's gate passes only when the triggering case improves, no required
    criterion regresses on any non-stale golden case, nothing required is
    undecided, every invariant passes, every expected answer that differs from
    the base's is a revision signed for this comparison and materialised, and a
    tripped tripwire has the lead's clearance (not needed to propose; on the
    expedited route a trip always fails). Full runs and engineering patches go
    to release_gate and engineering_gate, which need no improvement. Missing,
    expired or inconsistent evidence, and any unsettled effect behind either
    arm, is undecided.
    """

    def evaluate(self, gate: str, subject: Mapping, source: EvidenceSource) -> GateResult:
        if gate == FULL_RUN:  # a release's full run, not a ruling's subject
            return release_gate(subject, source)
        if gate == ENGINEERING:  # an engineering patch's full run
            return engineering_gate(subject, source)
        failed, undecided = [], []
        try:
            self._evaluate(gate, subject, source, failed, undecided)
        except _Undecided as stop:
            undecided.append(str(stop))
        except (ValueError, KeyError, TypeError) as exc:  # malformed evidence never passes
            undecided.append(f"the evidence is inconsistent: {type(exc).__name__}")
        if failed:
            return GateResult(Decision.FAIL, tuple(failed + undecided))
        if undecided:
            return GateResult(Decision.UNDECIDED, tuple(undecided))
        return GateResult(Decision.PASS)

    def _evaluate(self, gate, subject, source, failed, undecided):
        def need(record_id, kind):
            found = source.record(record_id, kind) if isinstance(record_id, str) else None
            if found is None:
                raise _Undecided(f"{kind} evidence {record_id} is missing")
            return found

        profile = source.profile_document(subject["profile"]["name"], subject["profile"]["version"])
        try:
            policy = Policy.from_document((profile or {}).get("evaluation"))
        except (ValueError, KeyError, TypeError) as exc:
            raise _Undecided(f"evaluation policy unusable: {exc}") from None
        if errors := policy.readiness_errors():
            raise _Undecided("evaluation policy not ready: " + "; ".join(errors))

        # The check: it passed, and every invariant the profile lists passed (EITL-16).
        check = need(subject["check_evidence_id"], "check")
        invariants = set((profile or {}).get("invariants", ()))
        results = check.get("invariants", {})
        if not check.get("passed") or set(results) != invariants or not all(
                r.get("passed") for r in results.values()):
            failed.append("a check or invariant failed")
        if subject.get("candidate_manifest") != check.get("execution_digest") or sorted(
                p["digest"] for p in subject.get("patches", [])) != sorted(check.get("patch_digests", [])):
            failed.append("the check is not for this subject's patches and execution")

        # The evaluation context, and that the subject pins exactly what it holds.
        ctx = need(subject["evaluation_context_id"], "evaluation")
        pins = {
            "check_evidence_id": ctx["check_evidence_id"], "baseline_id": ctx["baseline_id"],
            "candidate_evidence_id": ctx["candidate_evidence_id"],
            "policy_version": policy.version, "base_commit": ctx["base_ref"],
            "grading_record_ids": sorted(ctx["grading"]["baseline"] + ctx["grading"]["candidate"]),
            "reviewer_record_ids": sorted(ctx["reviewer_record_ids"]),
            "expected_value_revisions": sorted(ctx["expected_value_revisions"],
                                               key=lambda r: r["rev_id"]),
        }
        for name, expected in pins.items():
            pinned = subject.get(name)
            if isinstance(pinned, list):
                pinned = sorted(pinned, key=lambda r: r["rev_id"] if isinstance(r, dict) else r)
            if pinned != expected:
                raise _Undecided(f"the subject's {name} is not the evaluation's")
        if len(set(pins["grading_record_ids"])) != len(pins["grading_record_ids"]):
            raise _Undecided("a grading record is pinned more than once")
        if ctx["policy"] != {"version": policy.version, "digest": policy.digest}:
            raise _Undecided("the evidence was graded under another evaluation policy")
        if ctx["ruling"]["id"] != subject["ruling"]["id"] or ctx["profile"] != subject["profile"]:
            raise _Undecided("the evidence belongs to another ruling or profile")
        created = datetime.fromisoformat(ctx["created_at"])
        if source.now() - created > timedelta(days=policy.max_evidence_age_days):
            undecided.append("the evidence has expired")
        if unsettled := source.unsettled_effects(ctx["workflow_id"]):
            undecided.append(f"{len(unsettled)} effect(s) behind this evidence are started or unknown")

        # Both arms, their provenance, and one result per distinct execution.
        baseline = need(ctx["baseline_id"], "baseline")
        candidate = need(ctx["candidate_evidence_id"], "candidate")
        arms, pairs, outcomes = {}, {}, {}
        for name, arm, check_id in (("baseline", baseline, ctx["reference_check_id"]),
                                    ("candidate", candidate, ctx["check_evidence_id"])):
            if arm["grading_ids"] != ctx["grading"][name]:
                raise _Undecided(f"the {name} arm's gradings are not the evaluation's")
            arms[name] = bound_arm(source, need, arm, name, need(check_id, "check"), policy)
            for g in arms[name]:
                if g["answer_key_ref"] != ctx["answer_key_ref"]:
                    raise _Undecided(f"a {name} grading used another answer key")
            pairs[name] = arm_results(arm, arms[name])
            outcomes[name] = case_outcomes(arm, arms[name], policy.tripwire_outcome)
        if blocked := source.unsettled_under(baseline["source_effects"] + candidate["source_effects"]):
            undecided.append(f"{len(blocked)} effect(s) behind the arms are started or unknown")

        self._expected_values(ctx, arms, need, source, failed)

        content = source.ruling_content(subject["ruling"]["id"], subject["ruling"]["version"]) or {}
        triggering = content.get("triggering_case")
        golden, stale = governed_plan(need, source, ctx["golden"]["membership_id"], subject["profile"]["name"])
        stale = set(stale)
        if triggering != ctx["triggering_case"] or triggering in stale or not triggering:
            raise _Undecided("the triggering case is not the evaluation's, or it is stale")
        plan = sorted(set(golden) - stale | {triggering})
        for c in policy.required:
            if len(set(golden) - stale) < c["min_cases"]:
                undecided.append(f"criterion {c['id']}: fewer than {c['min_cases']} non-stale cases "
                                 f"({len(stale)} stale cases excluded)")
        unstable = set()
        if ctx.get("noise_floor_id"):
            floor = need(ctx["noise_floor_id"], "noise_floor")
            unstable = {c for c, r in floor["criteria"].items() if r["unstable"]}
        classes = classify_plan(plan, [c["id"] for c in policy.required],
                                pairs["baseline"], pairs["candidate"])
        for (case, crit), (cls, _) in sorted(classes.items()):
            if cls == REGRESSION:  # instability never removes a regression
                failed.append(f"{case}: {crit} regresses")
            elif cls == UNDECIDED:
                undecided.append(f"{case}: {crit} undecided")
            elif crit in unstable:
                undecided.append(f"{case}: {crit} is unstable at the noise floor and can't gate")
        triggered = [classes[(triggering, c["id"])][0] for c in policy.required]
        if IMPROVEMENT not in triggered and UNDECIDED not in triggered:
            failed.append("the triggering case does not improve")

        # The tripwire: past the threshold, the expert lead must review, whoever signed.
        trip = tripwire({c: outcomes["baseline"][c] for c in plan if c in outcomes["baseline"]},
                        {c: outcomes["candidate"][c] for c in plan if c in outcomes["candidate"]},
                        policy.tripwire_max_shift_pct)
        if trip["tripped"]:
            if gate == "expedite":
                failed.append("the tripwire tripped; an expedited ruling can't ship past it")
            elif gate != "propose" and not source.tripwire_cleared(digest(dict(subject))):
                undecided.append(TRIPWIRE_REVIEW_REQUIRED)

    @staticmethod
    def _expected_values(ctx, arms, need, source, failed):
        """Every expected answer that differs from the base's answer key must be a
        revision signed for this comparison and materialised in the key these
        gradings used. The base is the reference check's own tree, not anything
        the evaluation declares; gradings against any other key are a regrade,
        whatever the evaluation calls itself, and the original answers come from
        the same operations' gradings against the base."""
        base = comparison_base(need, ctx)
        current = expected_revisions(arms["baseline"] + arms["candidate"])
        if ctx["answer_key_ref"] == base:
            original = current
        else:
            originals = [source.grading_for(g["operation_id"], base) for g in arms["baseline"] + arms["candidate"]]
            if None in originals:
                raise _Undecided("a regraded arm has no grading against its base to compare with")
            original = expected_revisions(originals)
        if set(original) != set(current):
            raise _Undecided("the regraded evaluation covers other cases")
        changed = {case: rev for case, rev in current.items() if rev != original[case]}
        listed = sorted(ctx["expected_value_revisions"], key=lambda r: r["rev_id"])
        if sorted(changed.values(), key=lambda r: r["rev_id"]) != listed:
            failed.append("an expected answer changed without being listed as a revision")
        for case, rev in sorted(changed.items()):
            found = source.revision(rev["rev_id"], rev["content_hash"])
            manifest = (found or {}).get("manifest") or {}
            signed_for = source.record(manifest.get("evaluation_id") or "", "evaluation") or {}
            if (not found or found["signers"] != {"author", "validator"}
                    or not same_comparison(signed_for, ctx)
                    or [r["case_id"] for r in manifest.get("regressions", [])] != [case]
                    or manifest.get("old") != original[case]):
                failed.append(f"expected-value revision {rev['rev_id']} is not signed for this "
                              "comparison and materialised")


def governed_plan(need, source, membership_id, profile) -> tuple[list[str], list[str]]:
    """(non-stale members, stale members) of a governed membership. An unadopted
    or ungoverned membership never activates; staleness is derived from the
    policy stamps, not taken from anyone's list."""
    found = need(membership_id, "golden")
    if found["profile"] != profile or digest(found["membership"]) != found["digest"]:
        raise _Undecided("the golden membership is not this profile's")
    if not source.golden_governed(profile, found["digest"]):
        raise _Undecided("the golden membership is not governed: founding adoption needs three people "
                         "including the expert lead, and every change two")
    return split(found["membership"])


def comparison_base(need, ctx) -> str:
    """The tree both arms ran from: the reference check's base, with no patches,
    and the candidate check applied to the same base. The evaluation's own base and
    golden refs must agree with it; they are never the authority."""
    reference = need(ctx["reference_check_id"], "check")
    candidate = need(ctx["check_evidence_id"], "check")
    base = reference["base_ref"]
    if (reference["patch_digests"] or reference["candidate_ref"] != base
            or candidate["base_ref"] != base):
        raise _Undecided("the evaluation's checks don't share one base")
    if ctx["base_ref"] != base or ctx["golden"]["ref"] != base:
        raise _Undecided("the evaluation's declared base isn't its checks' base")
    return base


def same_comparison(original: Mapping, ctx: Mapping) -> bool:
    """The same ruling, run from the same two checks."""
    return bool(original) and all(original.get(k) == ctx.get(k) for k in (
        "ruling", "profile", "reference_check_id", "check_evidence_id"))


class _Undecided(ValueError):
    pass


# -- the release: its full run and its value report ----------------------------------

MIN_GROUP = 15  # non-stale cases a stratum needs before its group results are more than diagnostic
UNAVAILABLE = "unavailable"


def _needer(source: EvidenceSource):
    def need(record_id, kind):
        found = source.record(record_id, kind) if isinstance(record_id, str) else None
        if found is None:
            raise _Undecided(f"{kind} evidence {record_id} is missing")
        return found
    return need


def _compared(run: Mapping, source: EvidenceSource, need, checks: dict, membership_id: str, answer_key_ref: str):
    """A full run's two arms, each run from its own check, every operation graded
    once against `answer_key_ref`, planned from a governed membership, under the
    profile's ready evaluation policy. Shared by a release's full run and an
    engineering patch's."""
    profile = run["profile"]
    policy = Policy.from_document((source.profile_document(profile["name"], profile["version"]) or {})
                                  .get("evaluation"))
    if policy.readiness_errors() or run["policy"] != {"version": policy.version, "digest": policy.digest}:
        raise _Undecided("the run wasn't graded under the profile's ready evaluation policy")
    cases, stale = governed_plan(need, source, membership_id, profile["name"])
    arms, effects = {}, []
    for name, check in (("baseline", checks["reference"]), ("candidate", checks["candidate"])):
        arm = need(run[f"{name}_id"], name)
        gradings = bound_arm(source, need, arm, name, check, policy)
        if {g["answer_key_ref"] for g in gradings} != {answer_key_ref}:
            raise _Undecided(f"the {name} arm isn't graded against one answer key, the run's")
        arms[name] = (arm, arm_results(arm, gradings))
        effects += arm["source_effects"]
    unsettled = len(source.unsettled_under(effects)) + len(source.unsettled_effects(run["workflow_id"]))
    return policy, cases, stale, arms, unsettled


def _release(run: Mapping, source: EvidenceSource):
    """Resolve a release's full run: the candidate's head against the release
    reference, both from the run's own checks (no patches), graded against the
    head's answer key, planned from the head's governed membership. The reference
    is the candidate's main and the membership is the head's, both derived from
    the candidate; the run only names the head it ran, which must be the head."""
    need = _needer(source)
    rc = source.release_candidate(run["release"]["profile"], run["release"]["period"])
    if rc is None or run["head"] != {k: rc.head[k] for k in ("commit", "ref")}:
        raise _Undecided("the run is not of the candidate's head")
    reference, head = need(run["reference_check_id"], "check"), need(run["candidate_check_id"], "check")
    if (reference["patch_digests"] or head["patch_digests"] or not reference["passed"] or not head["passed"]
            or reference["candidate_ref"] != rc.main["ref"]
            or head["candidate_ref"] != rc.head["ref"]):
        raise _Undecided("the run's checks aren't passing checks of the candidate's main and head")
    policy, cases, stale, arms, unsettled = _compared(
        run, source, need, {"reference": reference, "candidate": head}, rc.head["membership"], rc.head["ref"])
    return policy, cases, stale, arms, unsettled, need, rc


def _verdict(policy, cases, arms, unsettled: int, failed=(), undecided=()) -> GateResult:
    """A full run passes only when no required criterion regresses or is undecided
    on any non-stale golden case and nothing behind it is unsettled."""
    failed = list(failed)
    undecided = list(undecided) + [f"{unsettled} effect(s) behind the run are started or unknown"] * bool(unsettled)
    for c in policy.required:
        if len(cases) < c["min_cases"]:
            undecided.append(f"criterion {c['id']}: fewer than {c['min_cases']} non-stale cases")
    classes = classify_plan(cases, [c["id"] for c in policy.required], arms["baseline"][1], arms["candidate"][1])
    for (case, crit), (cls, _) in sorted(classes.items()):
        if cls == REGRESSION:
            failed.append(f"{case}: {crit} regresses")
        elif cls == UNDECIDED:
            undecided.append(f"{case}: {crit} undecided")
    if failed:
        return GateResult(Decision.FAIL, tuple(failed + undecided))
    return GateResult(Decision.UNDECIDED, tuple(undecided)) if undecided else GateResult(Decision.PASS)


def _unusable(exc) -> GateResult:
    return GateResult(Decision.UNDECIDED, (str(exc) if isinstance(exc, _Undecided)
                                           else f"the run is inconsistent: {type(exc).__name__}",))


def release_gate(run: Mapping, source: EvidenceSource) -> GateResult:
    """The full run passes only when no required criterion regresses or is
    undecided on any non-stale golden case and nothing behind it is unsettled."""
    try:
        policy, cases, _, arms, unsettled, _, _ = _release(run, source)
    except (_Undecided, ValueError, KeyError, TypeError) as exc:
        return _unusable(exc)
    return _verdict(policy, cases, arms, unsettled)


# -- engineering patches: the full run, and the outcomes it moves -----------------------


def engineering_gate(subject: Mapping, source: EvidenceSource) -> GateResult:
    """An engineering patch's full run: its patches checked on exactly the base it
    ships on (the release reference, with whatever stacks below it), against that
    base, over every non-stale case of the base's governed membership with the
    policy's repeats, both arms graded against the base's answer key. The check
    and every invariant pass, nothing required regresses or is undecided, nothing
    behind it is unsettled, and it hasn't expired. The register derives the
    outcomes it moves from these same records and needs the lead on each one."""
    patch, run, base = subject["patch"], subject["run"], subject["base"]
    need = _needer(source)
    try:
        if run["patch_id"] != patch["id"] or run["base"] != {"ref": base["ref"]}:
            raise _Undecided("the run isn't of this patch on the base it ships on")
        reference, candidate = need(run["reference_check_id"], "check"), need(run["candidate_check_id"], "check")
        invariants = set((source.profile_document(**run["profile"]) or {}).get("invariants", ()))
        if (reference["patch_digests"] or not reference["passed"] or reference["candidate_ref"] != base["ref"]
                or candidate["base_ref"] != base["ref"]
                or sorted(candidate["patch_digests"]) != sorted(p["digest"] for p in ruling_patches(patch["patches"]))):
            raise _Undecided("the run's checks aren't of the base, and of exactly this patch on it")
        failed = [] if candidate["passed"] and set(candidate["invariants"]) == invariants and all(
            r.get("passed") for r in candidate["invariants"].values()) else ["a check or invariant failed"]
        policy, cases, _, arms, unsettled = _compared(
            run, source, need, {"reference": reference, "candidate": candidate}, base["membership"], base["ref"])
        expired = source.now() - datetime.fromisoformat(run["created_at"]) > timedelta(
            days=policy.max_evidence_age_days)
    except (_Undecided, ValueError, KeyError, TypeError) as exc:
        return _unusable(exc)
    return _verdict(policy, cases, arms, unsettled, failed, ["the evidence has expired"] * expired)


def moved_outcomes(cases, baseline: Mapping, base_gradings: list[dict], candidate: Mapping,
                   cand_gradings: list[dict]) -> dict[str, dict]:
    """Every case whose outcome the candidate moved, among `cases` (the governed
    plan and every case either arm attempted; never an arm's own list): for any
    graded field, the share of counted attempts giving each value differs between
    the arms (exactly: 4 of 5 and 1 of 5 are a move even if both arms saw both
    values; 3 of 3 and 1 of 1 are not), or one arm has nothing to show (it can't
    be shown unmoved). Both arms are graded against one answer key, so a pass
    turning into a fail moves a value, and so does one wrong answer turning into
    another. The arms are bound to their receipts by `bound_arm` first.
    case -> {field: {baseline: {value: attempts}, candidate: {value: attempts}}}."""
    def counts(arm, gradings):
        ok = {(a["operation_id"], a["case_id"], a["repeat"]) for a in arm["attempts"] if a["status"] == "succeeded"}
        out = defaultdict(lambda: defaultdict(lambda: defaultdict(int)))
        for g in gradings:
            for r in g["results"]:
                if (g["operation_id"], r["case_id"], r["repeat"]) in ok and r["actual_value"] is not None:
                    out[r["case_id"]][r["field"]][r["actual_value"]] += 1
        return out

    def shares(values):
        total = sum(values.values())
        return {v: Fraction(n, total) for v, n in values.items()}
    base, cand = counts(baseline, base_gradings), counts(candidate, cand_gradings)
    fields = sorted({r["field"] for g in base_gradings + cand_gradings for r in g["results"]})
    attempted = {a["case_id"] for arm in (baseline, candidate) for a in arm["attempts"]}
    moved = {}
    for case in sorted(set(cases) | attempted):
        diff = {f: {"baseline": dict(sorted(base[case][f].items())), "candidate": dict(sorted(cand[case][f].items()))}
                for f in fields if not base[case][f] or not cand[case][f] or shares(base[case][f]) != shares(cand[case][f])}
        if diff:
            moved[case] = diff
    return moved


def _counts(classes: dict, crit: str) -> dict:
    out = {cls: 0 for cls in (IMPROVEMENT, REGRESSION, UNCHANGED, UNDECIDED)}
    for (_, c), (cls, _) in classes.items():
        if c == crit:
            out[cls] += 1
    return out | {"denominator": sum(out.values())}


def _resources(need, arm: dict, cases: set) -> dict:
    """Model use over the matched cases' successful attempts. A measure any attempt
    didn't report is unavailable, never zero; nothing here reports cost or retries."""
    calls = [m for op in arm["operation_record_ids"] for a in need(op, "operation")["attempts"]
             if a["case_id"] in cases and a["status"] == "succeeded" for m in a.get("model", [])]
    out = {"model_calls": len(calls), "cost": UNAVAILABLE, "retries": UNAVAILABLE}
    for k in ("input_tokens", "output_tokens", "latency_ms"):
        values = [m.get(k) for m in calls]
        out[k] = sum(values) if values and all(isinstance(v, int) for v in values) else UNAVAILABLE
    return out


def ruling_effect(evaluation_id: str, source: EvidenceSource) -> dict:
    """One ruling's incremental effect, against its own base: classes per criterion."""
    def need(record_id, kind):
        found = source.record(record_id, kind)
        if found is None:
            raise _Undecided(f"{kind} evidence {record_id} is missing")
        return found
    ctx = need(evaluation_id, "evaluation")
    pairs = [arm_results(arm, [need(g, "grading") for g in arm["grading_ids"]])
             for arm in (need(ctx["baseline_id"], "baseline"), need(ctx["candidate_evidence_id"], "candidate"))]
    crits = [c["id"] for c in Policy.from_document(
        source.profile_document(**ctx["profile"])["evaluation"]).required]
    golden, _ = governed_plan(need, source, ctx["golden"]["membership_id"], ctx["profile"]["name"])
    own = classify_plan(sorted(set(golden) | {ctx["triggering_case"]}), crits, *pairs)
    return {c: _counts(own, c) for c in crits}


def value_report(run: Mapping, source: EvidenceSource) -> dict:
    """The release value report, required before final review even when the
    conclusion is that benefit isn't established: per-criterion and per-group
    results with denominators, matched resource use, and which claims the
    evidence supports. Each ruling's own incremental effect is listed against its
    own base and never summed into the release's."""
    body = {"release_run_id": run["id"], "head": run.get("head")}  # the reference is the candidate's main
    try:
        policy, cases, stale, arms, unsettled, need, rc = _release(run, source)
    except (_Undecided, ValueError, KeyError, TypeError) as exc:
        return record("value_report", body | {"evidence": f"unusable: {exc}", "claims": []})
    crits = [c["id"] for c in policy.required]
    classes = classify_plan(cases, crits, arms["baseline"][1], arms["candidate"][1])
    membership = need(rc.head["membership"], "golden")["membership"]
    groups = defaultdict(list)
    for entry in membership["cases"]:
        if entry["case_id"] in cases:
            groups[",".join(f"{k}={v}" for k, v in sorted(entry["strata"].items()))].append(entry["case_id"])
    per_group = {g: {"cases": len(ids), "diagnostic_only": len(ids) < MIN_GROUP,
                     "criteria": {c: _counts({k: v for k, v in classes.items() if k[0] in ids}, c)
                                  for c in crits}}
                 for g, ids in sorted(groups.items())}
    matched = {c for c in cases if all(any(r is not None for k in crits for r in arms[a][1].get((c, k), []))
                                       for a in ("baseline", "candidate"))}
    totals = {cls: sum(_counts(classes, c)[cls] for c in crits)
              for cls in (IMPROVEMENT, REGRESSION, UNDECIDED)}
    clean = not totals[REGRESSION] and not totals[UNDECIDED] and not unsettled
    rulings = [{"ruling_id": item["id"], "evaluation_id": item["evaluation_id"],
                "base": need(item["evaluation_id"], "evaluation")["base_ref"],
                "criteria": ruling_effect(item["evaluation_id"], source)}
               for item in run["items"] if item["kind"] == "ruling"]
    claims = [
        {"claim": "no required criterion regresses on any non-stale golden case", "supported": clean},
        {"claim": "the release improves required criteria on the golden set",
         "supported": clean and totals[IMPROVEMENT] > 0},
        {"claim": "group-level effects", "supported": clean and bool(per_group) and not any(
            g["diagnostic_only"] for g in per_group.values())},
    ]
    return record("value_report", body | {
        "cases": len(cases), "stale_excluded": stale,
        "per_criterion": {c: _counts(classes, c) for c in crits}, "per_group": per_group,
        "resources": {"matched_cases": len(matched), **{
            name: _resources(need, arms[name][0], matched) for name in ("baseline", "candidate")}},
        "benefit": "established" if claims[1]["supported"] else "not established",
        "claims": claims, "rulings": rulings,
        "rulings_note": "each ruling's effect is against its own base; they are never summed",
    })
