"""The register: rulings, their versions, approval subjects, signatures and history.

Storage is SQLite and insert-only, and the rules live in the database file as
triggers, so they hold for any connection, including hand-typed SQL:
- no row is ever updated, deleted or replaced;
- the lifecycle and command tables are sealed at creation and checked on open;
- a transition must be a lifecycle edge from the current state, on the current
  subject, and an expert's decision needs that expert's signature;
- a new version starts in draft, with a subject naming that exact version.
Every read rebuilds the approval subject from the stored version and requires the
stored manifest to be exactly those bytes, with the subject id their hash; the
same verified manifest is what signers see and what every gate evaluates.

Every command runs in one IMMEDIATE transaction: it reads the current state and
subject, checks the request against them, and writes, with no other writer in
between. A refused command writes nothing.
"""

import functools
import inspect
import json
import re
import sqlite3
from collections.abc import Callable, Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass, replace
from datetime import datetime

from . import golden as golden_module
from . import ledger as ledger_module
from . import lifecycle as lifecycle_module
from . import sessions as sessions_module
from .canonical import canonical_json, digest, digest_bytes
from .effects import OUTSIDE_TEMPORAL, issue_grant
from .evidence import (
    LABELS,
    REGRESSION,
    Policy,
    arm_results,
    classify_plan,
    comparison_base,
    record_id_ok,
    value_report,
)
from .evidence import record as make_record
from .gates import FULL_RUN, EvidenceGate
from .git import MAIN, branch, pull
from .identity import (
    AUDIT,
    DEVELOPMENT_SIGNING,
    EXPERTS,
    Identity,
    IdentityAdapter,
    SigningPolicy,
    UnknownIdentity,
    audit_json,
    roles_from,
    signing_intent,
)
from .ids import new_id, timestamp, utc_now
from .plugin import PROTOCOL_VERSION, PluginRefused
from .schema import Profile, normalise, readiness_errors, shape_errors, subject_manifest
from .sessions import APPROVED

# Which transitions each command may produce. Every edge here must be in
# lifecycle.yaml, and every edge in lifecycle.yaml must be produced by some
# command (both checked by tests), so the file stays the single oracle.
COMMAND_EDGES = {
    "propose": {("draft", "proposed")},
    "validate": {("proposed", "validated")},
    "reject": {("proposed", "draft")},
    "revise": {("proposed", "draft")},
    "dispute": {("proposed", "disputed")},
    "lead_approve": {("disputed", "validated")},
    "lead_return": {("disputed", "draft")},
    "subject_changed": {
        ("proposed", "draft"),
        ("validated", "draft"),
        ("expedited", "draft"),
        ("in_release_candidate", "draft"),
    },
    "build": {("validated", "in_release_candidate")},
    "roll": {("validated", "validated")},
    "expedite": {("validated", "expedited")},
    "expedite_gate_failed": {("expedited", "validated")},
    "deploy": {("expedited", "merged")},
    "merge": {("in_release_candidate", "merged")},
    "drop": {("in_release_candidate", "draft")},
    "revert": {("merged", "reverted")},
    "supersede": {("merged", "superseded")},
}
# Commands that record an expert's decision: the transition needs a signature
# with one of these decisions, from these capacities, on the current subject,
# given in the current state, and the actor must be the latest such signer.
# kind -> (decisions, capacities, distinct capacities required)
SIGNED = {
    "propose": (("approve",), ("author",), 1),
    "validate": (("approve",), ("validator",), 1),
    "reject": (("reject",), ("validator",), 1),
    "revise": (("revise",), ("validator",), 1),
    "dispute": (("reject", "revise"), ("validator",), 1),
    "lead_approve": (("approve",), ("lead",), 1),
    "lead_return": (("return",), ("lead",), 1),
    "expedite": (("expedite",), ("author", "validator"), 2),
}
# A validator response other than approval ends a round without agreement.
# The second such round ends in a dispute; a third round is never opened.
ROUND_LIMIT = 2
_ROUND_ENDS = {"reject", "revise"}
_AGREEMENTS = {"validate", "lead_approve", "lead_return"}

# SQL fragments for "this ruling's current ..." inside triggers.
_STATE = ("COALESCE((SELECT to_state FROM transitions WHERE ruling_id = NEW.ruling_id "
          "ORDER BY seq DESC LIMIT 1), 'draft')")
_EPOCH = "COALESCE((SELECT max(seq) FROM transitions WHERE ruling_id = NEW.ruling_id), 0)"
_SUBJECT = ("(SELECT subject_id FROM versions WHERE ruling_id = NEW.ruling_id "
            "ORDER BY version DESC LIMIT 1)")
_AUTHOR = ("(SELECT author FROM versions WHERE ruling_id = NEW.ruling_id "
           "ORDER BY version DESC LIMIT 1)")
_EDGE = ("command_edges ce WHERE ce.kind = NEW.kind AND ce.from_state = NEW.from_state "
         "AND ce.to_state = NEW.to_state")
# The signatures that authorise this transition's command edge.
_SIGNERS = (
    "FROM command_edges ce JOIN signatures s ON s.ruling_id = NEW.ruling_id "
    f"AND s.subject_id = NEW.subject_id AND s.epoch = {_EPOCH} "
    "AND instr(',' || ce.decisions || ',', ',' || s.decision || ',') > 0 "
    "AND instr(',' || ce.capacities || ',', ',' || s.capacity || ',') > 0 "
    "WHERE ce.kind = NEW.kind AND ce.from_state = NEW.from_state AND ce.to_state = NEW.to_state"
)

# Every table is insert-only. The rules live in the database file as triggers,
# so they hold for any connection, not just this module's.
_KEYS = {
    "meta": [("key",)],
    "lifecycle_edges": [("from_state", "to_state")],
    "command_edges": [("kind", "from_state", "to_state")],
    "profiles": [("name", "version")],
    "subjects": [("subject_id",)],
    "rulings": [("id",)],
    "versions": [("ruling_id", "version")],
    "transitions": [("seq",)],
    "signatures": [("seq",), ("id",), ("request_id",)],
    "signing_uses": [("attestation",)],
    "releases": [("id",)],
    "records": [("seq",), ("id",)],
    "decisions": [("seq",), ("request_id",)],
    "sessions": [("id",)],
    "turns": [("session_id", "n")],
    "triage_routes": [("profile", "version", "verdict", "cause")],
    **ledger_module.KEYS,
}
# Evidence records a workflow may attach. Expected-value revisions are recorded
# only by record_revision, after both signatures.
EVIDENCE_KINDS = ("check", "operation", "grading", "baseline", "candidate", "evaluation",
                  "noise_floor", "reviewer", "reviewer_qualification", "revision_manifest",
                  "patch_set", "golden", "release_run", "value_report")
# Recorded only by the register's own commands.
_COMMAND_KINDS = ("revision", "golden_change", "invariant_proposal", "conformance", "staleness_queue")
_RECORD_KINDS = ", ".join(f"'{k}'" for k in (*EVIDENCE_KINDS, *_COMMAND_KINDS))
DECISION_KINDS = ("revision_signature", "adjudication", "tripwire_clearance", "golden_founding",
                  "golden_change", "invariant_decision", "release_review", "field_verdict")
# A grade from the host review tool; every other decision is a signature, which
# needs an identity that may sign (a fresh step-up, with sign-in).
UNSIGNED_DECISIONS = ("field_verdict",)
_MANIFEST = "(SELECT body FROM records WHERE id = NEW.ref AND kind = 'revision_manifest')"
# Who may add which kind of turn to a session. Triage and confirmation are the
# expert's decisions, made only through their own commands.
TURNS = (("platform", "start"), ("expert", "message"), ("assistant", "message"), ("tool", "tool"),
         ("expert", "triage"), ("assistant", "restatement"), ("expert", "confirmation"),
         ("expert", "draft"), ("assistant", "draft"),
         ("platform", "superseded"),  # a triage or restatement took back a yes and the drafts after it
         ("platform", "context"))  # what a model request left out, or why it wasn't made
FIELD_VERDICTS = ("right", "wrong")  # the expert's grade of a field in the host review tool
MAX_TURN_BYTES = 256 * 1024
# This session's latest triage, and whether it resolved to a ruling.
_TRIAGE = ("(SELECT body FROM turns WHERE session_id = NEW.session_id AND kind = 'triage' "
           "ORDER BY n DESC LIMIT 1)")
_ROUTE = f"json_extract({_TRIAGE}, '$.triage.resolved_route')"
_RULING_ROUTE = f"COALESCE({_ROUTE}, '') LIKE 'ruling:%'"
_LAST = ("(SELECT max(n) FROM turns WHERE session_id = NEW.session_id AND kind = '{}')")


def _kinds_outside(patches: str, route: str) -> str:
    """SQL: a patch in the JSON array `patches` whose kind the route doesn't allow."""
    return (f"EXISTS (SELECT 1 FROM json_each({patches}) p WHERE instr(',' || substr({route}, 8) || ',', "
            "',' || json_extract(p.value, '$.kind') || ',') = 0)")

_SCHEMA = (
    # Tables keyed by text or several columns are WITHOUT ROWID: a hidden rowid
    # would let INSERT OR REPLACE with an existing rowid and a new key delete a
    # row without any key colliding. Integer keys are the rowid, so the
    # collision triggers below cover them.
    "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID",
    """CREATE TABLE lifecycle_edges (
         from_state TEXT NOT NULL, to_state TEXT NOT NULL, guard TEXT NOT NULL,
         PRIMARY KEY (from_state, to_state)) WITHOUT ROWID""",
    """CREATE TABLE command_edges (
         kind TEXT NOT NULL, from_state TEXT NOT NULL, to_state TEXT NOT NULL,
         decisions TEXT, capacities TEXT, quorum INTEGER NOT NULL,
         PRIMARY KEY (kind, from_state, to_state)) WITHOUT ROWID""",
    """CREATE TABLE profiles (
         name TEXT NOT NULL, version INTEGER NOT NULL, document TEXT NOT NULL,
         PRIMARY KEY (name, version)) WITHOUT ROWID""",
    "CREATE TABLE subjects (subject_id TEXT PRIMARY KEY, manifest TEXT NOT NULL) WITHOUT ROWID",
    """CREATE TABLE rulings (
         id TEXT PRIMARY KEY, profile TEXT NOT NULL, profile_version INTEGER NOT NULL,
         created_by TEXT NOT NULL, created_at TEXT NOT NULL,
         FOREIGN KEY (profile, profile_version) REFERENCES profiles (name, version)) WITHOUT ROWID""",
    """CREATE TABLE versions (
         ruling_id TEXT NOT NULL REFERENCES rulings (id), version INTEGER NOT NULL,
         author TEXT NOT NULL, content TEXT NOT NULL,
         subject_id TEXT NOT NULL REFERENCES subjects (subject_id), created_at TEXT NOT NULL,
         PRIMARY KEY (ruling_id, version)) WITHOUT ROWID""",
    """CREATE TABLE transitions (
         seq INTEGER PRIMARY KEY AUTOINCREMENT,
         ruling_id TEXT NOT NULL REFERENCES rulings (id),
         from_state TEXT NOT NULL, to_state TEXT NOT NULL, kind TEXT NOT NULL,
         actor TEXT NOT NULL, reason TEXT NOT NULL, subject_id TEXT NOT NULL, at TEXT NOT NULL)""",
    """CREATE TABLE signatures (
         seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
         request_id TEXT NOT NULL UNIQUE, ruling_id TEXT NOT NULL REFERENCES rulings (id),
         subject_id TEXT NOT NULL, epoch INTEGER NOT NULL, signer TEXT NOT NULL,
         roles TEXT NOT NULL, capacity TEXT NOT NULL, decision TEXT NOT NULL,
         reason TEXT NOT NULL, at TEXT NOT NULL, authentication TEXT)""",
    """CREATE TABLE releases (
         id TEXT PRIMARY KEY, profile TEXT NOT NULL, period TEXT NOT NULL,
         document TEXT NOT NULL, at TEXT NOT NULL) WITHOUT ROWID""",
    # Evidence: content-addressed records (id = digest of the rest), verified on
    # read, in the order they were recorded.
    f"""CREATE TABLE records (
         seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE,
         kind TEXT NOT NULL CHECK (kind IN ({_RECORD_KINDS})), body TEXT NOT NULL)""",
    # People's decisions about evidence: signing a proposed expected-value
    # revision, adjudicating a cannot-judge label, clearing a tripped tripwire.
    f"""CREATE TABLE decisions (
         seq INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL UNIQUE,
         kind TEXT NOT NULL CHECK (kind IN ({", ".join(f"'{k}'" for k in DECISION_KINDS)})),
         ref TEXT NOT NULL, person TEXT NOT NULL, capacity TEXT NOT NULL,
         decision TEXT NOT NULL, reason TEXT NOT NULL, at TEXT NOT NULL, authentication TEXT)""",
    # Sessions: one case, one field, one expert, and its turns in order. The base
    # is the candidate base the session was opened on; turn 1 is the start trace.
    """CREATE TABLE sessions (
         id TEXT PRIMARY KEY, profile TEXT NOT NULL, profile_version INTEGER NOT NULL,
         case_id TEXT NOT NULL, field TEXT NOT NULL, run TEXT NOT NULL, expert TEXT NOT NULL,
         base_commit TEXT, base_ref TEXT NOT NULL, at TEXT NOT NULL,
         FOREIGN KEY (profile, profile_version) REFERENCES profiles (name, version)) WITHOUT ROWID""",
    """CREATE TABLE turns (
         session_id TEXT NOT NULL REFERENCES sessions (id), n INTEGER NOT NULL,
         role TEXT NOT NULL, kind TEXT NOT NULL, body TEXT NOT NULL, at TEXT NOT NULL,
         PRIMARY KEY (session_id, n)) WITHOUT ROWID""",
    # What the profile's routing gives each classification, written with the
    # profile by the one routing function (eitl.sessions.triage); every stored
    # triage must be one of these, whoever writes it.
    """CREATE TABLE triage_routes (
         profile TEXT NOT NULL, version INTEGER NOT NULL, verdict TEXT NOT NULL, cause TEXT NOT NULL,
         matching_rules TEXT NOT NULL, candidate_routes TEXT NOT NULL,
         PRIMARY KEY (profile, version, verdict, cause),
         FOREIGN KEY (profile, version) REFERENCES profiles (name, version)) WITHOUT ROWID""",
    # Each sign-in attestation signs once: its id, the moment it was used.
    """CREATE TABLE signing_uses (
         attestation TEXT PRIMARY KEY, at TEXT NOT NULL) WITHOUT ROWID""",
    *ledger_module.SCHEMA,
    "CREATE INDEX transitions_by_ruling ON transitions (ruling_id, seq)",
    "CREATE INDEX signatures_by_ruling ON signatures (ruling_id, seq)",
    # The oracle tables are written once, at creation, then sealed.
    *(
        f"""CREATE TRIGGER {table}_sealed BEFORE INSERT ON {table}
            WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'sealed')
            BEGIN SELECT RAISE(ABORT, '{table} is sealed'); END"""
        for table in ("meta", "lifecycle_edges", "command_edges")
    ),
    # A new version starts in draft, takes the next number, and carries its own
    # subject: one whose manifest names this ruling, version and author.
    f"""CREATE TRIGGER versions_start_in_draft BEFORE INSERT ON versions
        WHEN NOT EXISTS (SELECT 1 FROM rulings WHERE id = NEW.ruling_id)
          OR NEW.version IS NOT COALESCE(
               (SELECT max(version) FROM versions WHERE ruling_id = NEW.ruling_id), 0) + 1
          OR {_STATE} <> 'draft'
          OR NOT EXISTS (SELECT 1 FROM subjects WHERE subject_id = NEW.subject_id
               AND json_extract(manifest, '$.ruling.id') = NEW.ruling_id
               AND json_extract(manifest, '$.ruling.version') = NEW.version
               AND json_extract(manifest, '$.ruling.author') = NEW.author)
        BEGIN SELECT RAISE(ABORT, 'a version starts in draft with its own subject'); END""",
    # Every version stands on its author's confirmation: a recorded yes, in the
    # author's own session on the ruling's triggering case, to exactly its
    # statement and triage. So no patch attaches without one preceding it.
    # It must still be that session's current yes (the latest triage, restatement or
    # confirmation there, the same rule as the code), and the ruling carries at
    # least one patch, every one of a kind its confirmed route allows.
    f"""CREATE TRIGGER versions_stand_on_a_confirmation BEFORE INSERT ON versions
        WHEN NOT EXISTS (SELECT 1 FROM turns t JOIN sessions s ON s.id = t.session_id
          WHERE s.id || '/' || t.n = json_extract(NEW.content, '$.confirmation_turn')
            AND t.kind = 'confirmation' AND s.expert = NEW.author
            AND s.profile = (SELECT profile FROM rulings WHERE id = NEW.ruling_id)
            AND s.case_id = json_extract(NEW.content, '$.triggering_case')
            AND json_extract(t.body, '$.statement') = json_extract(NEW.content, '$.statement')
            AND json_extract(t.body, '$.triage') = json_extract(NEW.content, '$.triage')
            AND NOT EXISTS (SELECT 1 FROM turns x WHERE x.session_id = s.id AND x.n > t.n
                            AND x.kind IN ('triage', 'restatement', 'confirmation'))
            AND json_extract(t.body, '$.triage.resolved_route') LIKE 'ruling:%'
            AND json_array_length(NEW.content, '$.patches') > 0
            AND NOT {_kinds_outside("NEW.content, '$.patches'", "json_extract(t.body, '$.triage.resolved_route')")})
        BEGIN SELECT RAISE(ABORT, 'a ruling stands on its author''s current confirmation and its route'); END""",
    # A stored triage is what the profile's routing gives its classification: its
    # matching rules and candidate routes, resolved only to its single route, or
    # by the expert to one of several, right after the same unresolved triage.
    f"""CREATE TRIGGER triage_turns_follow_the_profile BEFORE INSERT ON turns
        WHEN NEW.kind = 'triage' AND (
             (SELECT count(*) FROM json_each(NEW.body)) <> 3
          OR (SELECT count(*) FROM json_each(NEW.body, '$.triage')) <> 4
          OR NOT EXISTS (SELECT 1 FROM sessions s JOIN triage_routes r ON r.profile = s.profile
                 AND r.version = s.profile_version
               WHERE s.id = NEW.session_id AND json_extract(NEW.body, '$.profile_version') = s.profile_version
                 AND r.verdict = json_extract(NEW.body, '$.triage.verdict')
                 AND r.cause = json_extract(NEW.body, '$.triage.cause')
                 AND r.matching_rules = json_extract(NEW.body, '$.triage.matching_rules')
                 AND r.candidate_routes = json_extract(NEW.body, '$.candidate_routes')
                 AND CASE
                   WHEN json_extract(NEW.body, '$.triage.resolved_route') IS NULL
                     THEN json_array_length(r.candidate_routes) <> 1
                   WHEN json_array_length(r.candidate_routes) = 1
                     THEN json_extract(NEW.body, '$.triage.resolved_route') = json_extract(r.candidate_routes, '$[0]')
                   ELSE json_extract(NEW.body, '$.triage.resolved_route')
                          IN (SELECT value FROM json_each(r.candidate_routes))
                     AND {_ROUTE} IS NULL
                     AND json_extract({_TRIAGE}, '$.triage.verdict') = r.verdict
                     AND json_extract({_TRIAGE}, '$.triage.cause') = r.cause END))
        BEGIN SELECT RAISE(ABORT, 'a triage is what the profile''s routing gives its classification'); END""",
    # A classification the profile's vocabulary has.
    """CREATE TRIGGER triage_routes_follow_the_vocabulary BEFORE INSERT ON triage_routes
        WHEN NOT EXISTS (SELECT 1 FROM profiles p WHERE p.name = NEW.profile AND p.version = NEW.version
          AND EXISTS (SELECT 1 FROM json_each(p.document, '$.triage.verdicts') WHERE value = NEW.verdict)
          AND EXISTS (SELECT 1 FROM json_each(p.document, '$.triage.causes') WHERE value = NEW.cause))
        BEGIN SELECT RAISE(ABORT, 'a route for a classification outside the vocabulary'); END""",
    # Turns come in order, from whoever may add that kind. A restatement needs a
    # triage resolved to a ruling; a confirmation is a yes to the latest
    # restatement, made after the triage in force (triage < restatement <
    # confirmation); a draft patch comes only after that yes, before anything
    # changes it, and only of the confirmed route's patch kinds.
    f"""CREATE TRIGGER turns_follow_the_session BEFORE INSERT ON turns
        WHEN NOT EXISTS (SELECT 1 FROM sessions WHERE id = NEW.session_id)
          OR NEW.n IS NOT COALESCE((SELECT max(n) FROM turns WHERE session_id = NEW.session_id), 0) + 1
          OR (NEW.n = 1) IS NOT (NEW.kind = 'start')
          OR (NEW.role, NEW.kind) NOT IN (VALUES {", ".join(f"('{r}', '{k}')" for r, k in TURNS)})
          OR (NEW.kind IN ('restatement', 'draft', 'confirmation') AND NOT {_RULING_ROUTE})
          OR (NEW.kind = 'confirmation' AND (
                json_extract(NEW.body, '$.triage') IS NOT json_extract({_TRIAGE}, '$.triage')
             OR json_extract(NEW.body, '$.restatement') IS NOT {_LAST.format("restatement")}
             OR json_extract(NEW.body, '$.restatement') < {_LAST.format("triage")}
             OR json_extract(NEW.body, '$.statement') IS NOT (SELECT json_extract(body, '$.statement')
                  FROM turns WHERE session_id = NEW.session_id AND kind = 'restatement'
                  AND n = json_extract(NEW.body, '$.restatement'))))
          OR (NEW.kind = 'draft' AND (
                (SELECT kind FROM turns WHERE session_id = NEW.session_id
                   AND kind IN ('triage', 'restatement', 'confirmation') ORDER BY n DESC LIMIT 1) IS NOT 'confirmation'
             OR {_kinds_outside("NEW.body, '$.patches'", _ROUTE)}))
        BEGIN SELECT RAISE(ABORT, 'turns follow the session: triage, restatement, confirmation, then code'); END""",
    # A transition is an edge in lifecycle.yaml, made by a known command, from
    # the ruling's current state, on its current subject.
    f"""CREATE TRIGGER transitions_follow_lifecycle BEFORE INSERT ON transitions
        WHEN NOT EXISTS (SELECT 1 FROM lifecycle_edges
                         WHERE from_state = NEW.from_state AND to_state = NEW.to_state)
          OR NOT EXISTS (SELECT 1 FROM {_EDGE})
          OR NEW.from_state IS NOT {_STATE}
          OR NEW.subject_id IS NOT {_SUBJECT}
        BEGIN SELECT RAISE(ABORT, 'transition not in lifecycle.yaml'); END""",
    # An expert's decision moves a ruling only with that expert's signature.
    f"""CREATE TRIGGER transitions_need_signatures BEFORE INSERT ON transitions
        WHEN (SELECT decisions FROM {_EDGE}) IS NOT NULL AND (
             (SELECT count(DISTINCT s.capacity) {_SIGNERS}) < (SELECT quorum FROM {_EDGE})
          OR NEW.actor IS NOT (SELECT s.signer {_SIGNERS} ORDER BY s.seq DESC LIMIT 1))
        BEGIN SELECT RAISE(ABORT, 'an expert decision needs its signature'); END""",
    # A signature is given on the current subject, in the current state; a
    # validator or lead approval never comes from the author.
    f"""CREATE TRIGGER signatures_bind_current_subject BEFORE INSERT ON signatures
        WHEN NOT EXISTS (SELECT 1 FROM rulings WHERE id = NEW.ruling_id)
          OR NEW.subject_id IS NOT {_SUBJECT}
          OR NEW.epoch IS NOT {_EPOCH}
          OR (NEW.decision = 'approve' AND NEW.capacity IN ('validator', 'lead')
              AND NEW.signer = {_AUTHOR})
          OR (NEW.decision = 'approve' AND NEW.capacity = 'author' AND NEW.signer IS NOT {_AUTHOR})
        BEGIN SELECT RAISE(ABORT, 'a signature binds the current subject'); END""",
    # A revision manifest is signed for exactly one regression labelled intended:
    # first by the ruling's author, then once by a different person as validator.
    f"""CREATE TRIGGER revision_signatures_one_intended_regression BEFORE INSERT ON decisions
        WHEN NEW.kind = 'revision_signature' AND (
             {_MANIFEST} IS NULL
          OR json_extract({_MANIFEST}, '$.label') IS NOT 'intended'
          OR json_array_length({_MANIFEST}, '$.regressions') IS NOT 1
          OR NEW.capacity NOT IN ('author', 'validator') OR NEW.decision <> 'approve'
          OR EXISTS (SELECT 1 FROM decisions d WHERE d.kind = 'revision_signature'
                     AND d.ref = NEW.ref AND (d.capacity = NEW.capacity OR d.person = NEW.person))
          OR (NEW.capacity = 'author' AND NEW.person IS NOT (
                SELECT author FROM versions WHERE ruling_id = json_extract({_MANIFEST}, '$.ruling_id')
                ORDER BY version DESC LIMIT 1))
          OR (NEW.capacity = 'validator' AND NOT EXISTS (SELECT 1 FROM decisions d
                WHERE d.kind = 'revision_signature' AND d.ref = NEW.ref AND d.capacity = 'author')))
        BEGIN SELECT RAISE(ABORT, 'one intended regression, signed by its author then a validator'); END""",
    # Only a cannot-judge label is adjudicated, once, to intended or real.
    """CREATE TRIGGER adjudications_settle_cannot_judge_once BEFORE INSERT ON decisions
        WHEN NEW.kind = 'adjudication' AND (NEW.decision NOT IN ('intended', 'real')
          OR EXISTS (SELECT 1 FROM decisions d WHERE d.kind = 'adjudication' AND d.ref = NEW.ref))
        BEGIN SELECT RAISE(ABORT, 'only a cannot-judge label is adjudicated, once'); END""",
    # Founding adoption: each person signs a founding membership once.
    """CREATE TRIGGER golden_founding_once_per_person BEFORE INSERT ON decisions
        WHEN NEW.kind = 'golden_founding' AND (NEW.capacity NOT IN ('expert', 'lead')
          OR EXISTS (SELECT 1 FROM decisions d WHERE d.kind = 'golden_founding' AND d.ref = NEW.ref
                     AND d.person = NEW.person))
        BEGIN SELECT RAISE(ABORT, 'each person signs a founding membership once'); END""",
    # A membership change: proposed by one person, then validated by a different one.
    """CREATE TRIGGER golden_changes_need_two_people BEFORE INSERT ON decisions
        WHEN NEW.kind = 'golden_change' AND (NEW.capacity NOT IN ('proposer', 'validator')
          OR EXISTS (SELECT 1 FROM decisions d WHERE d.kind = 'golden_change' AND d.ref = NEW.ref
                     AND (d.capacity = NEW.capacity OR d.person = NEW.person))
          OR (NEW.capacity = 'validator' AND NOT EXISTS (SELECT 1 FROM decisions d
                WHERE d.kind = 'golden_change' AND d.ref = NEW.ref AND d.capacity = 'proposer')))
        BEGIN SELECT RAISE(ABORT, 'a golden change is proposed by one person and validated by another'); END""",
    # The expert lead accepts or declines an invariant proposal, once.
    """CREATE TRIGGER invariant_proposals_decided_once BEFORE INSERT ON decisions
        WHEN NEW.kind = 'invariant_decision' AND (NEW.decision NOT IN ('accept', 'decline')
          OR NEW.capacity <> 'lead'
          OR EXISTS (SELECT 1 FROM decisions d WHERE d.kind = 'invariant_decision' AND d.ref = NEW.ref))
        BEGIN SELECT RAISE(ABORT, 'the lead decides an invariant proposal once'); END""",
    # No row is ever replaced: an insert that collides with any key is refused
    # before INSERT OR REPLACE could delete the existing row.
    *(
        f"""CREATE TRIGGER {table}_no_replace_{i} BEFORE INSERT ON {table}
            WHEN EXISTS (SELECT 1 FROM {table} WHERE
              {" AND ".join(f"{c} = NEW.{c}" for c in key)})
            BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END"""
        for table, keys in _KEYS.items()
        for i, key in enumerate(keys)
    ),
    *(
        f"""CREATE TRIGGER {table}_no_{action.lower()} BEFORE {action} ON {table}
            BEGIN SELECT RAISE(ABORT, '{table} is append-only'); END"""
        for table in _KEYS
        for action in ("UPDATE", "DELETE")
    ),
)
_PERIOD = re.compile(r"\d{4}-W(0[1-9]|[1-4]\d|5[0-3])")


def _routing(db) -> list[tuple]:
    """Every triage route the registered profiles' routing gives, computed from the
    profile documents by the one routing function."""
    rows = []
    for name, version, document in db.execute("SELECT name, version, document FROM profiles"):
        vocabulary = json.loads(document).get("triage") or {"verdicts": [], "causes": []}
        for verdict in vocabulary["verdicts"]:
            for cause in vocabulary["causes"]:
                routed = sessions_module.triage(vocabulary, verdict, cause)
                rows.append((name, version, verdict, cause,
                             canonical_json(routed["triage"]["matching_rules"]).decode(),
                             canonical_json(routed["candidate_routes"]).decode()))
    return sorted(rows)


def _check_routing(db) -> None:
    """The stored routes are exactly the derived ones: none missing, none extra,
    none different. No row is trusted on its own."""
    stored = sorted(db.execute("SELECT profile, version, verdict, cause, matching_rules, candidate_routes "
                               "FROM triage_routes"))
    if stored != _routing(db):
        raise Refused("corrupt_register", "the triage routes aren't what the profiles' routing gives")


def _same_profile(attested, resolved) -> bool:
    """An attestation names its profile ({name, version}: that version exactly) or,
    from a policy that binds only the profile, its name."""
    if isinstance(attested, Mapping):
        return dict(attested) == dict(resolved)
    return attested == resolved["name"]


def _signs(method):
    """A command that signs. What it signs, its name and every argument but the
    actor and request id, is the intent its sign-in attestation must name."""
    parameters = inspect.signature(method)

    @functools.wraps(method)
    def command(self, *args, **kwargs):
        bound = parameters.bind(self, *args, **kwargs)
        bound.apply_defaults()
        arguments = {k: v for k, v in bound.arguments.items() if k not in ("self", "actor", "request_id")}
        outer, self._intent = self._intent, signing_intent(method.__name__, arguments)
        try:
            return method(self, *args, **kwargs)
        finally:
            self._intent = outer
    return command


def _run(run) -> str:
    """A run of the target, as the host review tool names it."""
    if not isinstance(run, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", run):
        raise Refused("run", "a session and a verdict name the run they grade")
    return run


def _oracle(lifecycle):
    edges = sorted((a, b, guard) for (a, b), guard in lifecycle.edges.items())
    commands = sorted(
        (kind, a, b, *((",".join(SIGNED[kind][0]), ",".join(SIGNED[kind][1]), SIGNED[kind][2])
                       if kind in SIGNED else (None, None, 0)))
        for kind, pairs in COMMAND_EDGES.items()
        for a, b in pairs
    )
    return edges, commands


def _connect(path, lifecycle, *, check_same_thread: bool = True) -> sqlite3.Connection:
    """Open the register file, creating it if new, and check it on every open:
    the schema, triggers and oracle tables are exactly what this code and the
    packaged lifecycle.yaml define, or it refuses to open."""
    db = sqlite3.connect(path, isolation_level=None, timeout=10, check_same_thread=check_same_thread)
    db.execute("PRAGMA foreign_keys = ON")
    edges, commands = _oracle(lifecycle)
    db.execute("BEGIN IMMEDIATE")
    try:
        exists = db.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'meta'").fetchone()
        if not exists:
            for statement in _SCHEMA:
                db.execute(statement)
            db.executemany("INSERT INTO lifecycle_edges VALUES (?, ?, ?)", edges)
            db.executemany("INSERT INTO command_edges VALUES (?, ?, ?, ?, ?, ?)", commands)
            db.execute("INSERT INTO meta VALUES ('lifecycle_digest', ?)", (lifecycle.digest,))
            db.execute("INSERT INTO meta VALUES ('sealed', 'true')")
        schema = {sql for (sql,) in db.execute(
            "SELECT sql FROM sqlite_master WHERE sql IS NOT NULL AND name <> 'sqlite_sequence'")}
        if schema != set(_SCHEMA):
            raise Refused("corrupt_register", "the register's schema or triggers were altered")
        stored = dict(db.execute("SELECT key, value FROM meta"))
        if (stored.get("lifecycle_digest") != lifecycle.digest
                or sorted(db.execute("SELECT * FROM lifecycle_edges")) != edges):
            raise lifecycle_module.LifecycleError(
                "this register was created with a different lifecycle.yaml")
        if sorted(db.execute("SELECT * FROM command_edges")) != commands:
            raise Refused("corrupt_register", "the register's command edges were altered")
        _check_routing(db)
    except BaseException:
        db.execute("ROLLBACK")
        db.close()
        raise
    db.execute("COMMIT")
    return db


def open_ledger(path, clock: Callable[[], datetime] = utc_now) -> ledger_module.Ledger:
    """The effect ledger on its own connection, through the same checked open.
    One caller at a time may use it from any thread (the sweep hops threads)."""
    return ledger_module.Ledger(_connect(path, lifecycle_module.load(), check_same_thread=False), clock)


class Refused(Exception):
    """The register refused a command; nothing was written."""

    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code


class StaleSubject(Refused):
    def __init__(self, message: str):
        super().__init__("stale_subject", message)


@dataclass(frozen=True)
class Transition:
    seq: int
    from_state: str
    to_state: str
    kind: str
    actor: str
    reason: str
    subject_id: str
    at: str


@dataclass(frozen=True)
class Signature:
    id: str
    request_id: str
    subject_id: str
    epoch: int
    signer: str
    roles: tuple[str, ...]
    capacity: str
    decision: str
    reason: str
    at: str
    authentication: dict | None = None  # iss, sub, auth_time, acr, amr: how the signer signed in


@dataclass(frozen=True)
class Subject:
    id: str
    manifest: dict


@dataclass(frozen=True)
class Ruling:
    id: str
    profile: dict
    version: int
    author: str
    content: dict
    subject_id: str
    state: str
    history: tuple[Transition, ...]
    signatures: tuple[Signature, ...]

    @property
    def epoch(self) -> int:
        """The seq of the latest transition; signatures count only within one epoch."""
        return self.history[-1].seq if self.history else 0

    def document(self) -> dict:
        """The ruling in the spec's shape."""
        return {
            "id": self.id,
            "version": self.version,
            "profile": self.profile,
            **self.content,
            "author": self.author,
            "approvals": [s.id for s in self.signatures if s.decision == "approve"],
            "state": self.state,
            "state_history": [
                {"from": t.from_state, "to": t.to_state, "actor": t.actor,
                 "reason": t.reason, "at": t.at}
                for t in self.history
            ],
        }


@dataclass(frozen=True)
class ReleaseCandidate:
    """The release as the register decided it: a fold of its events."""
    id: str  # profile/period
    branch: str
    main: dict  # {commit, ref, membership}: what it was built on
    items: tuple[dict, ...]  # {id, kind, subject_id, commit, ref, membership}, bottom first
    skipped: tuple[tuple[str, str], ...]  # (id, reason)
    merged: bool

    @property
    def included(self) -> tuple[str, ...]:
        return tuple(i["id"] for i in self.items)

    @property
    def head(self) -> dict:
        top = self.items[-1] if self.items else self.main
        return {k: top[k] for k in ("commit", "ref", "membership")}


class Register:
    def __init__(
        self,
        path,
        *,
        identities: IdentityAdapter,
        gates: EvidenceGate,
        lifecycle: lifecycle_module.Lifecycle | None = None,
        clock: Callable[[], datetime] = utc_now,
        shipping=None,
        plugins: Mapping[str, Callable] | None = None,
        signing: SigningPolicy | None = None,
    ):
        self.lifecycle = lifecycle or lifecycle_module.load()
        self._identities = identities
        self._gates = gates
        self._shipping = shipping  # the source-control boundary (eitl.release.GitShipping)
        self._plugins = dict(plugins or {})  # profile -> plugin factory, for sessions
        # None: every signature needs a sign-in attestation; DEVELOPMENT_SIGNING: none do.
        self._signing_policy = signing
        self._intent = None  # what the signing command running now signs
        self._clock = clock
        self._db = _connect(path, self.lifecycle)
        self.ledger = ledger_module.Ledger(self._db, clock)

    def close(self):
        self._db.close()

    # -- setup -------------------------------------------------------------

    @contextmanager
    def _snapshot(self):
        """Several reads that see one consistent state."""
        if self._db.in_transaction:
            yield
            return
        self._db.execute("BEGIN")
        try:
            yield
        finally:
            self._db.execute("COMMIT")

    @contextmanager
    def _tx(self):
        self._db.execute("BEGIN IMMEDIATE")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK")
            raise
        self._db.execute("COMMIT")

    def add_profile(self, profile: Profile, conformance) -> None:
        """Register a profile, only with its plugin's passing conformance report at
        the protocol version this platform speaks, for this profile."""
        report = getattr(conformance, "__dict__", None) or {}
        if not (getattr(conformance, "passed", False) and report.get("protocol_version") == PROTOCOL_VERSION
                and report.get("profile") == profile.ref):
            raise Refused("conformance", "a profile needs its plugin's passing conformance report "
                                         f"at protocol {PROTOCOL_VERSION}")
        document = canonical_json(profile.document()).decode()
        with self._tx():
            self.ledger.put_records([make_record("conformance", {
                "profile": profile.ref, "report": {k: report[k] for k in (
                    "kit_version", "protocol_version", "fixture_version", "paths_covered", "failures")}})])
            row = self._db.execute(
                "SELECT document FROM profiles WHERE name = ? AND version = ?",
                (profile.name, profile.version),
            ).fetchone()
            if row and row[0] != document:
                raise Refused("profile_immutable", "a profile version never changes; bump it")
            if not row:
                self._db.execute(
                    "INSERT INTO profiles VALUES (?, ?, ?)",
                    (profile.name, profile.version, document),
                )
                self._db.executemany("INSERT INTO triage_routes VALUES (?, ?, ?, ?, ?, ?)",
                                     [r for r in _routing(self._db) if r[:2] == (profile.name, profile.version)])
            _check_routing(self._db)  # whether just written or already there

    # -- reads -------------------------------------------------------------

    def get(self, ruling_id: str) -> Ruling:
        with self._snapshot():
            return self._read(ruling_id)

    def _read(self, ruling_id: str) -> Ruling:
        row = self._db.execute(
            "SELECT profile, profile_version FROM rulings WHERE id = ?", (ruling_id,)
        ).fetchone()
        if not row:
            raise Refused("unknown_ruling", ruling_id)
        profile = {"name": row[0], "version": row[1]}
        version, author, content, subject_id = self._db.execute(
            "SELECT version, author, content, subject_id FROM versions "
            "WHERE ruling_id = ? ORDER BY version DESC LIMIT 1",
            (ruling_id,),
        ).fetchone()
        history = tuple(
            Transition(*r)
            for r in self._db.execute(
                "SELECT seq, from_state, to_state, kind, actor, reason, subject_id, at "
                "FROM transitions WHERE ruling_id = ? ORDER BY seq",
                (ruling_id,),
            )
        )
        signatures = tuple(
            Signature(r[0], r[1], r[2], r[3], r[4], tuple(json.loads(r[5])), *r[6:10],
                      json.loads(r[10]) if r[10] else None)
            for r in self._db.execute(
                "SELECT id, request_id, subject_id, epoch, signer, roles, capacity, decision, "
                "reason, at, authentication FROM signatures WHERE ruling_id = ? ORDER BY seq",
                (ruling_id,),
            )
        )
        state = history[-1].to_state if history else "draft"
        ruling = Ruling(ruling_id, profile, version, author, json.loads(content), subject_id,
                        state, history, signatures)
        self._manifest(ruling)  # fail closed before anything uses this ruling
        return ruling

    def subject(self, ruling_id: str) -> Subject:
        """The current approval subject: what a signer is shown and signs."""
        with self._snapshot():
            ruling = self._read(ruling_id)
            return Subject(ruling.subject_id, self._manifest(ruling))

    def rulings(self, profile: str, state: str | None = None) -> list[Ruling]:
        with self._snapshot():
            ids = [r[0] for r in self._db.execute(
                "SELECT id FROM rulings WHERE profile = ? ORDER BY created_at, id", (profile,)
            )]
            found = [self._read(i) for i in ids]
        return [r for r in found if state is None or r.state == state]

    @property
    def signing_policy(self):
        """None (attestations required), a policy object, or DEVELOPMENT_SIGNING."""
        return self._signing_policy

    def profile_names(self) -> list[str]:
        return [n for (n,) in self._db.execute("SELECT DISTINCT name FROM profiles ORDER BY name")]

    def latest_profile_document(self, name: str) -> dict | None:
        row = self._db.execute("SELECT document FROM profiles WHERE name = ? ORDER BY version DESC LIMIT 1",
                               (name,)).fetchone()
        return json.loads(row[0]) if row else None

    def lead_queue(self, profile: str) -> list[Ruling]:
        return self.rulings(profile, "disputed")

    def gate_result(self, ruling_id: str, gate: str):
        """What a gate decides on the current subject now: a read, for the people
        deciding (the commands evaluate it again when they act)."""
        with self._snapshot():
            ruling = self._read(ruling_id)
            return self._gates.evaluate(gate, self._manifest(ruling), self)

    def decisions_on(self, ref: str) -> list[dict]:
        """The decisions recorded on one reference, signatures included, in order."""
        return [{"kind": k, "person": p, "capacity": c, "decision": d, "reason": r, "at": at,
                 "authentication": json.loads(a) if a else None}
                for k, p, c, d, r, at, a in self._db.execute(
                    "SELECT kind, person, capacity, decision, reason, at, authentication FROM decisions "
                    "WHERE ref = ? ORDER BY seq", (ref,))]

    # -- authoring ---------------------------------------------------------

    def create(self, profile: str, content: dict, *, actor: str) -> Ruling:
        """An expert drafts a ruling, by hand or from a session (draft_ruling). Either
        way it stands on their recorded confirmation (see _put_version)."""
        with self._tx():
            ruling_id = self._create(profile, content, actor)
        return self.get(ruling_id)

    def _create(self, profile: str, content: dict, actor: str) -> str:
        prof = self._latest_profile(profile)
        who = self._resolve(actor, prof.name)
        if not who.has(*EXPERTS):
            raise Refused("role", "only experts author rulings")
        content = self._checked(content)
        ruling_id = new_id("rul")
        self._db.execute(
            "INSERT INTO rulings VALUES (?, ?, ?, ?, ?)",
            (ruling_id, prof.name, prof.version, who.person, self._now()),
        )
        self._put_version(ruling_id, 1, who.person, prof.ref, content)
        return ruling_id

    def _latest_profile(self, profile: str) -> Profile:
        row = self._db.execute(
            "SELECT document FROM profiles WHERE name = ? ORDER BY version DESC LIMIT 1", (profile,)
        ).fetchone()
        if not row:
            raise Refused("unknown_profile", "no such profile")
        return Profile.from_document(json.loads(row[0]))

    def edit(self, ruling_id: str, content: dict, *, actor: str) -> Ruling:
        """The author changes their ruling. A changed subject returns it to draft."""
        with self._tx():
            self._edit(self.get(ruling_id), content, actor)
        return self.get(ruling_id)

    def _edit(self, ruling, content, actor):
        who = self._resolve(actor, ruling.profile)
        if who.person != ruling.author or not who.has(*EXPERTS):
            raise Refused("role", "only the current author edits; validators revise")
        content = self._checked(content)
        if canonical_json(content) == canonical_json(ruling.content):
            return
        # The ruling returns to draft first; a new version only ever starts in draft.
        if ruling.state != "draft":
            self._move(ruling, "draft", "subject_changed", who, "subject changed")
        self._put_version(ruling.id, ruling.version + 1, ruling.author, ruling.profile, content)

    @_signs
    def revise(
        self, ruling_id: str, content: dict, *, subject_id: str, actor: str, request_id: str
    ) -> Ruling:
        """A validator rewrites the ruling in their own session; roles swap.

        A revision that would end the second round without agreement is not
        applied: the ruling goes to the expert lead as a dispute instead, with
        the refused revision's digest recorded, and no third round opens.
        """
        with self._tx():
            ruling, who = self._signing(ruling_id, subject_id, actor, request_id)
            self._as_validator(ruling, who)
            content = self._checked(content)
            if self._ends_last_round(ruling):
                self._sign(ruling, who, request_id, "validator", "revise",
                           f"revision not applied: {digest(content)}")
                self._move(ruling, "disputed", "dispute", who,
                           "second round ended without agreement")
                return self.get(ruling_id)
            self._sign(ruling, who, request_id, "validator", "revise", "revised")
            self._move(ruling, "draft", "revise", who, "validator revised; roles swap")
            self._put_version(ruling_id, ruling.version + 1, who.person, ruling.profile, content)
        return self.get(ruling_id)

    # -- signing -----------------------------------------------------------

    @_signs
    def sign(
        self,
        ruling_id: str,
        *,
        subject_id: str,
        capacity: str,
        decision: str,
        actor: str,
        request_id: str,
        reason: str = "",
    ) -> Ruling:
        """Record a signer's decision on the subject they saw.

        The subject id, the request id and the gates are checked in the same
        transaction that writes the signature and the transition.
        """
        with self._tx():
            ruling, who = self._signing(ruling_id, subject_id, actor, request_id)
            key = (ruling.state, capacity, decision)
            if key == ("draft", "author", "approve"):
                if who.person != ruling.author or not who.has(*EXPERTS):
                    raise Refused("role", "only the author approves a draft for proposal")
                prof = self._profile(ruling.profile)
                if errors := readiness_errors(ruling.content, prof):
                    raise Refused("schema", "; ".join(errors))
                if ruling.content["conflict_review"] != self._conflict_review(ruling.id, ruling.content):
                    raise Refused("conflict_review", "the conflict review isn't the register's current one: "
                                                     "review conflicts again before proposing")
                self._gate("propose", ruling)
                self._sign(ruling, who, request_id, capacity, decision, reason)
                self._move(ruling, "proposed", "propose", who, "author approved")
            elif key == ("proposed", "validator", "approve"):
                self._as_validator(ruling, who)
                self._gate("validate", ruling)
                self._sign(ruling, who, request_id, capacity, decision, reason)
                self._move(ruling, "validated", "validate", who, "validator approved")
                self._file_invariant_proposal(ruling)
            elif key == ("proposed", "validator", "reject"):
                self._as_validator(ruling, who)
                self._need_reason(reason)
                self._sign(ruling, who, request_id, capacity, decision, reason)
                if self._ends_last_round(ruling):
                    self._move(ruling, "disputed", "dispute", who,
                               f"second round ended without agreement: {reason}")
                else:
                    self._move(ruling, "draft", "reject", who, reason)
            elif key == ("disputed", "lead", "approve"):
                self._as_lead(ruling, who)
                if who.person == ruling.author:
                    raise Refused("self_validation", "a lead cannot validate their own ruling")
                self._gate("validate", ruling)
                self._sign(ruling, who, request_id, capacity, decision, reason)
                self._move(ruling, "validated", "lead_approve", who, "expert lead approved")
                self._file_invariant_proposal(ruling)
            elif key == ("disputed", "lead", "return"):
                self._as_lead(ruling, who)
                self._need_reason(reason)
                self._sign(ruling, who, request_id, capacity, decision, reason)
                self._move(ruling, "draft", "lead_return", who, reason)
            elif key in (("validated", "author", "expedite"), ("validated", "validator", "expedite")):
                self._mark_expedite(ruling, who, request_id, capacity, reason)
            else:
                raise Refused("illegal_decision", f"{capacity} {decision} in state {ruling.state}")
        return self.get(ruling_id)

    def _mark_expedite(self, ruling, who, request_id, capacity, reason):
        expected = ruling.author if capacity == "author" else self._validator_of(ruling)
        if who.person != expected:
            raise Refused("role", f"only the ruling's {capacity} marks it expedited")
        self._sign(ruling, who, request_id, capacity, "expedite", reason)
        marked = {
            s.capacity
            for s in self.get(ruling.id).signatures
            if s.decision == "expedite" and s.subject_id == ruling.subject_id
            and s.epoch == ruling.epoch
        }
        if marked == {"author", "validator"}:
            self._gate("expedite", ruling)
            self._move(ruling, "expedited", "expedite", who, "author and validator marked it")

    # -- shipping ----------------------------------------------------------
    # The register decides what the release branch and main hold. Commits come
    # from the configured source-control boundary (`shipping`, see
    # eitl.release.GitShipping), called inside the deciding transaction, and what
    # a commit is (its tree's ref in the plugin, its golden membership) is always
    # derived through that boundary, never taken from a caller. A `tip` is
    # {commit, ref, membership record id}. Refs move afterwards, at most once,
    # each move reserved here against the decision it carries (ref_move).

    def main_head(self, profile: str) -> dict | None:
        events = self.main_events(profile)
        return events[-1]["head"] if events else None

    def observe_main(self, profile: str) -> dict:
        """Where source control's main is, the first time the platform looks; after
        that, the register's own main is what counts."""
        with self._tx():
            return self._observe(profile)

    def _observe(self, profile):
        known = self.main_head(profile)
        if known is not None:
            return known
        main = self._tip(profile, self._shipping_for().head(profile))
        self._event(profile, "main", {"event": "main", "head": main, "cause": "observed"})
        return main

    def main_events(self, profile: str) -> list[dict]:
        """How main's head moved: first observed, then by releases, expedites and reverts."""
        return self._events(profile, "main")

    def commit_of(self, ruling_id: str) -> str:
        """The commit that carries a merged ruling on main."""
        ruling = self.get(ruling_id)
        for event in self.main_events(ruling.profile["name"]):
            if event["cause"] == f"expedite:{ruling_id}":
                return event["head"]["commit"]
        for (period,) in self._db.execute("SELECT DISTINCT period FROM releases WHERE profile = ? AND "
                                          "period <> 'main'", (ruling.profile["name"],)).fetchall():
            rc = self.release_candidate(ruling.profile["name"], period)
            for item in rc.items if rc.merged else ():
                if item["id"] == ruling_id:
                    return item["commit"]
        raise Refused("not_merged", f"{ruling_id} has no commit on main")

    def release_candidate(self, profile: str, period: str) -> ReleaseCandidate | None:
        events = self._events(profile, period)
        if not events:
            return None
        built = events[0]
        items = next(e["items"] for e in reversed(events) if "items" in e)
        return ReleaseCandidate(f"{profile}/{period}", built["branch"], built["main"],
                                tuple(items), tuple(map(tuple, built["skipped"])),
                                any(e["event"] == "merged" for e in events))

    def release_queue(self, profile: str) -> list[tuple[str, object]]:
        """What the next cutoff stacks, in approval order: validated rulings and
        approved membership changes not shipped, withdrawn or in an open candidate."""
        queue = []
        for ruling in self.rulings(profile, "validated"):
            at = next(t.at for t in reversed(ruling.history)
                      if t.to_state == "validated" and t.from_state != "validated")
            queue.append((at, ruling.id, "ruling", ruling))
        for change in self.golden_changes(profile):
            if change["status"] == "approved":
                queue.append((change["approved_at"], change["id"], "golden_change", change))
        return [(kind, item) for _, _, kind, item in sorted(queue, key=lambda q: q[:2])]

    def build_release_candidate(self, profile: str, period: str, *, actor: str) -> ReleaseCandidate:
        """At the cutoff: stack every validated ruling and approved membership change
        whose base is the release base, in approval order, one commit each.

        The register decides what goes in and asks its source-control boundary to
        build each commit; the commit's tree ref and membership are then derived,
        not reported. A ruling's evidence base must be exactly the tree below it
        (main plus everything stacked before it); a change's `from` membership must
        be the membership below it. Disputed rulings and anything whose base isn't
        the release base are skipped and listed; validated rulings left out roll to
        the next period. A ruling's triggering case joins in its own commit, and
        nothing else about the membership may change there.
        """
        if not _PERIOD.fullmatch(period):
            raise Refused("period", "period must be an ISO week like 2026-W44")
        with self._tx():
            who = self._resolve(actor, profile)
            if not who.has("platform", "engineer"):
                raise Refused("role", "release candidates are built by the platform or engineering")
            if self._events(profile, period):
                raise Refused("already_built", f"eitl/{profile}/{period} was already built")
            if self._open(profile):
                raise Refused("open_release", f"{self._open(profile).branch} is still open: merge or drop it")
            main = self._observe(profile)
            items, skipped = self._stack(profile, who, main)
            for ruling in self.rulings(profile, "validated"):  # skipped: rolls to the next period
                self._move(ruling, "validated", "roll", who, "cutoff passed unbuilt; dry runs marked for rebase")
            self._event(profile, period, {"event": "built", "branch": f"eitl/{profile}/{period}",
                                          "main": main, "items": items, "skipped": skipped})
        return self.release_candidate(profile, period)

    def release_base(self, profile: str) -> dict:
        """The tree a new dry run starts from: main, the open candidate if there is
        one, and everything that would stack on them at the next cutoff."""
        with self._tx():
            return self._release_base(profile)

    def _release_base(self, profile: str) -> dict:
        """Derived by the build's own walk, rolled back to a savepoint."""
        self._db.execute("SAVEPOINT release_base")
        try:
            rc = self._open(profile)
            start = rc.head if rc else self._observe(profile)
            items, _ = self._stack(profile, Identity("platform", frozenset({"platform"})), start)
            head = items[-1] if items else start
            return {"commit": head["commit"], "ref": head["ref"],
                    "membership": self._membership(head)["membership"]}
        finally:
            self._db.execute("ROLLBACK TO release_base")
            self._db.execute("RELEASE release_base")

    def open_release(self, profile: str) -> ReleaseCandidate | None:
        """The candidate built and not yet merged, if there is one."""
        with self._snapshot():
            return self._open(profile)

    def _open(self, profile: str) -> ReleaseCandidate | None:
        for (period,) in self._db.execute("SELECT DISTINCT period FROM releases WHERE profile = ? "
                                          "AND period <> 'main'", (profile,)).fetchall():
            rc = self.release_candidate(profile, period)
            if rc.items and not rc.merged:
                return rc
        return None

    def _stack(self, profile, who, main):
        """The build's walk: from main, every queued item whose base is the tip below it."""
        current, items, skipped = main, [], []
        for ruling in self.rulings(profile, "disputed"):
            skipped.append((ruling.id, "open dispute"))
        for kind, item in self.release_queue(profile):
            if kind == "ruling":
                manifest = self._manifest(item)
                if manifest["base_commit"] != current["ref"]:
                    skipped.append((item.id, "its evidence base is not the release base; "
                                             "dry runs marked for rebase"))
                    continue
                result = self._gates.evaluate("release", manifest, self)
                if not result.passed:
                    skipped.append((item.id, f"release gate {result.decision}"))
                    continue
                built = self._built(profile, {"kind": kind, "id": item.id}, current)
                self._joined(profile, item, current, built)
                self._move(item, "in_release_candidate", "build", who, "included in a release candidate")
                items.append({"id": item.id, "kind": kind, "subject_id": item.subject_id, **built})
            else:
                if item["from"] != self._membership(current)["digest"]:
                    skipped.append((item["id"], "the membership moved since it was proposed"))
                    continue
                built = self._built(profile, {"kind": kind, "id": item["id"]}, current)
                if self._membership(built)["digest"] != item["to"]:
                    raise Refused("builder", "the commit doesn't make exactly the signed change")
                items.append({"id": item["id"], "kind": kind, "subject_id": None, **built})
            current = built
        return items, skipped

    def roll_cutoff(self, profile: str, *, actor: str) -> list[str]:
        """Validated rulings left unbuilt at the cutoff roll to the next period."""
        with self._tx():
            who = self._resolve(actor, profile)
            if not who.has("platform", "engineer"):
                raise Refused("role", "the cutoff is run by the platform or engineering")
            rolled = []
            for ruling in self.rulings(profile, "validated"):
                self._move(ruling, "validated", "roll", who,
                           "cutoff passed unbuilt; dry runs marked for rebase")
                rolled.append(ruling.id)
        return rolled

    def drop(self, item_id: str, *, actor: str, reason: str) -> ReleaseCandidate:
        """Engineering drops one commit with a reason. Everything stacked above it
        was built on it, so it leaves the candidate too: rulings return to draft
        (their base changed, which needs new evidence and fresh approval);
        membership changes return to the queue. The head is the commit below. Not
        while a move of the branch is in flight: it carries the head it read."""
        with self._tx():
            change = self.record(item_id, "golden_change")
            profile = change["profile"] if change else self.get(item_id).profile["name"]
            rc = self._open(profile)
            if rc is None or item_id not in rc.included:
                raise Refused("not_in_candidate", f"{item_id} is not in an open release candidate")
            period = rc.id.split("/")[1]
            who = self._resolve(actor, profile)
            if not who.has("engineer"):
                raise Refused("role", "only engineering drops a commit from a candidate")
            self._need_reason(reason)
            for ref in (branch(profile, period), pull(profile, period)):  # every move carrying the head
                self._ref_idle(profile, ref)
            at = rc.included.index(item_id)
            for item in rc.items[at:]:
                ruling = self.get(item["id"]) if item["kind"] == "ruling" else None
                if ruling and ruling.state == "in_release_candidate":  # an edit already sent it to draft
                    why = reason if item["id"] == item_id else (
                        f"stacked above {item_id}, which was dropped: {reason}")
                    self._move(ruling, "draft", "drop", who, why)
            self._event(profile, period, {"event": "dropped", "id": item_id, "reason": reason,
                                          "by": who.person, "removed": list(rc.included[at:]),
                                          "items": list(rc.items[:at])})
            return self.release_candidate(profile, period)

    def latest_release_run(self, profile: str, period: str) -> dict | None:
        for (record_id,) in self._db.execute(
                "SELECT id FROM records WHERE kind = 'release_run' ORDER BY seq DESC").fetchall():
            run = self.record(record_id, "release_run")
            if run["release"] == {"profile": profile, "period": period}:
                return run
        return None

    def release_review_manifest(self, profile: str, period: str) -> dict:
        """What the final release review binds: the head, every included subject,
        the combined evidence against the release reference, and the value report."""
        rc = self.release_candidate(profile, period)
        run = self.latest_release_run(profile, period)
        if rc is None or run is None or run["head"] != {k: rc.head[k] for k in ("commit", "ref")}:
            raise Refused("no_full_run", "merge needs the latest full run to match the head")
        report = value_report(run, self)
        if self.record(report["id"], "value_report") is None:
            raise Refused("no_value_report", "the value report hasn't been recorded")
        return {"release": rc.id, "head": rc.head, "items": [
                    {"id": i["id"], "kind": i["kind"], "subject_id": i["subject_id"]} for i in rc.items],
                "release_run_id": run["id"], "value_report_id": report["id"]}

    @_signs
    def review_release(self, profile: str, period: str, *, manifest_id: str, actor: str,
                       request_id: str) -> None:
        """The expert lead's final release review, on the manifest they saw."""
        with self._tx():
            who = self._resolve(actor, profile)
            if not who.has("expert_lead"):
                raise Refused("role", "the expert lead gives the final release review")
            if manifest_id != digest(self.release_review_manifest(profile, period)):
                raise StaleSubject("the candidate changed since it was reviewed; review it again")
            self._decide("release_review", manifest_id, who, "lead", "approve", "", request_id)

    def merge_release(self, profile: str, period: str, *, actor: str) -> ReleaseCandidate:
        """Engineering merges the candidate. Only when the latest full run is of
        this exact head against this candidate's main, over the head's membership,
        and passes (EITL-29); the final review binds what is merged now; main hasn't
        moved since the build and isn't being moved; and every ruling's evidence
        still passes. Main's head becomes the candidate's head."""
        with self._tx():
            who = self._resolve(actor, profile)
            if not who.has("engineer"):
                raise Refused("role", "only engineering merges a release candidate")
            rc = self.release_candidate(profile, period)
            if rc is None or rc.merged or not rc.items:
                raise Refused("nothing_to_merge", f"eitl/{profile}/{period} has nothing to merge")
            if self.main_head(profile) != rc.main:
                raise Refused("main_moved", "main moved since the candidate was built")
            self._ref_idle(profile, MAIN)
            self._main_unfenced(profile)
            manifest = digest(self.release_review_manifest(profile, period))  # the run is the head's
            run = self.latest_release_run(profile, period)
            result = self._gates.evaluate(FULL_RUN, run, self)
            if not result.passed:
                raise Refused("gate", f"release run {result.decision}: " + "; ".join(result.reasons))
            if not self._db.execute("SELECT 1 FROM decisions WHERE kind = 'release_review' AND ref = ?",
                                    (manifest,)).fetchone():
                raise Refused("review", "the final release review must bind this head, its subjects, "
                                        "evidence and value report")
            for item in rc.items:
                if item["kind"] == "ruling":
                    ruling = self.get(item["id"])
                    if ruling.state != "in_release_candidate" or ruling.subject_id != item["subject_id"]:
                        raise Refused("stale_subject", f"{ruling.id} changed since it was built: drop it")
                    self._gate("merge", ruling)
                    self._ship(ruling, who, "merge", "engineering merged the candidate")
            self._event(profile, "main", {"event": "main", "head": rc.head, "cause": f"release:{period}"})
            self._event(profile, period, {"event": "merged", "by": who.person, "head": rc.head})
        return self.release_candidate(profile, period)

    def check_expedite(self, ruling_id: str, *, actor: str, serving: str) -> dict:
        """Before an expedited ruling's deploy: the expedited evidence gate again, and
        it must ship alone, onto main as it is. Failing returns it to validated and
        the normal path. Passing fixes one plan: this subject, on this main, as
        exactly this build and ruleset, replacing `serving` (the build the
        coordinator served when it was planned; the coordinator refuses a command
        whose from-build isn't what it serves). The plan is the command's receipt:
        a retry gets the same plan, never one refreshed to a later serving build.
        From the plan until its completion main is fenced: no other expedite,
        merge or revert."""
        with self._tx():
            ruling = self.get(ruling_id)
            profile = ruling.profile["name"]
            who = self._resolve(actor, profile)
            if not who.has("platform", "engineer"):
                raise Refused("role", "expedited deploys are run by the platform or engineering")

            def plan():
                self._require("expedite_gate_failed", ruling.state, "validated")
                self._main_unfenced(profile)
                manifest = self._manifest(ruling)
                result = self._gates.evaluate("expedite", manifest, self)
                reasons = list(result.reasons)
                main = self.main_head(profile)
                if main is None or manifest["base_commit"] != main["ref"]:
                    reasons.append("it doesn't ship alone onto main: its evidence base isn't main")
                if not result.passed or len(reasons) != len(result.reasons):
                    self._move(ruling, "validated", "expedite_gate_failed", who,
                               f"evidence gate {result.decision}: " + "; ".join(reasons))
                    return {"passed": False}
                built = self._built(profile, {"kind": "ruling", "id": ruling.id}, main)
                self._joined(profile, ruling, main, built)
                return {"passed": True, "subject_id": ruling.subject_id, "base": main, "build": built,
                        "from_build": serving}
            return self.ledger.command(f"expedite/{ruling.subject_id}/plan", "expedite_plan",
                                       {"ruling_id": ruling.id, "subject_id": ruling.subject_id}, plan)

    def dispatch_expedite(self, ruling_id: str, *, actor: str, key: str, scope: str, workflow_id: str) -> dict:
        """Authorize the plan's deploy and claim its command, in one transaction: the
        ruling is still expedited on the planned subject, main is still the plan's
        base and isn't being moved, and the expedited gate still passes. A failing
        gate returns the ruling to validated and nothing is claimed. Once claimed,
        a retry gets the same command (the coordinator keeps its receipt)."""
        with self._tx():
            ruling = self.get(ruling_id)
            profile = ruling.profile["name"]
            who = self._resolve(actor, profile)
            if not who.has("platform", "engineer"):
                raise Refused("role", "expedited deploys are run by the platform or engineering")
            planned = self.ledger.receipt(f"expedite/{ruling.subject_id}/plan")
            if not planned or not planned["passed"]:
                raise Refused("no_plan", "no passing expedite plan for this subject")
            build = planned["build"]
            request = {"profile": profile, "from_build": planned["from_build"], "to_build": build["commit"],
                       "ruleset": build["ref"]}
            if self.ledger.effect(key) is None:
                if ruling.state != "expedited":
                    raise Refused("not_expedited", f"{ruling.id} is {ruling.state}")
                if self.main_head(profile) != planned["base"]:
                    raise Refused("main_moved", "main moved since the expedited ruling was planned")
                self._ref_idle(profile, MAIN)
                result = self._gates.evaluate("expedite", self._manifest(ruling), self)
                if not result.passed:
                    self._move(ruling, "validated", "expedite_gate_failed", who,
                               f"evidence gate {result.decision}: " + "; ".join(result.reasons))
                    return {"passed": False}
                try:
                    self.ledger.claim(key, scope=scope, workflow_id=workflow_id, occurrence="deploy",
                                      kind="deploy", target="coordinator.deploy", request_digest=digest(request),
                                      receipts=True, deadline=None, admitted=True, request=request)
                except ledger_module.LedgerRefused as refused:
                    raise Refused(refused.code, str(refused)) from None
            return {"passed": True, "request": request}

    def complete_expedited(self, ruling_id: str, *, actor: str, deploy_key: str) -> dict:
        """The drained deploy of this ruling's plan completed: the ledger shows the
        coordinator switched from the planned from-build to exactly the planned
        build and ruleset, and the plan is still current (same subject, main still
        its base, main not being moved). The ruling is merged and main's head is
        that build. A receipt in the same transaction: a retry of the same
        completion returns the original result."""
        with self._tx():
            ruling = self.get(ruling_id)
            profile = ruling.profile["name"]
            who = self._resolve(actor, profile)
            if not who.has("platform", "engineer"):
                raise Refused("role", "deploys are recorded by the platform or engineering")

            def complete():
                planned = self.ledger.receipt(f"expedite/{ruling.subject_id}/plan")
                if not planned or not planned["passed"] or planned["subject_id"] != ruling.subject_id:
                    raise Refused("no_plan", "no passing expedite plan for this subject")
                self._require("deploy", ruling.state, "merged")
                if self.main_head(profile) != planned["base"]:
                    raise Refused("main_moved", "main moved since the expedited ruling was planned")
                self._ref_idle(profile, MAIN)
                build = planned["build"]
                effect = self.ledger.effect(deploy_key)
                result = json.loads(effect.events[-1][2] or "{}") if effect and effect.events else {}
                done = effect and effect.state in ("succeeded", "resolved") and (
                    effect.events[-1][0] == "succeeded" or effect.events[-1][1] == "performed")
                if (not done or effect.target != "coordinator.deploy" or result.get("status") != "switched"
                        or effect.request != {"profile": profile, "from_build": planned["from_build"],
                                              "to_build": build["commit"], "ruleset": build["ref"]}):
                    raise Refused("not_deployed", "no completed drained deploy of the planned build")
                self._ship(ruling, who, "deploy", "drained deploy completed")
                self._event(profile, "main", {"event": "main", "head": build, "cause": f"expedite:{ruling.id}"})
                return {"state": "merged", "main": build["commit"]}
            return self.ledger.command(f"expedite/{ruling.subject_id}/complete", "expedite_complete",
                                       {"ruling_id": ruling.id, "deploy_key": deploy_key}, complete)

    def _main_unfenced(self, profile: str) -> None:
        """Refused while an expedited plan holds main: planned, its ruling still
        expedited, not completed, and its deploy not settled without a switch."""
        for ruling in self.rulings(profile, "expedited"):
            planned = self.ledger.receipt(f"expedite/{ruling.subject_id}/plan")
            if not planned or not planned["passed"] or self.ledger.receipt(
                    f"expedite/{ruling.subject_id}/complete"):
                continue
            deploys = [e for e in self.ledger.effects() if e.target == "coordinator.deploy" and e.request
                       and e.request.get("to_build") == planned["build"]["commit"]]
            ended = deploys and all(e.settled and json.loads(e.events[-1][2] or "{}").get("status") != "switched"
                                    for e in deploys)
            if not ended:
                raise Refused("expedite_in_flight", f"{ruling.id}'s expedited deploy holds main")

    def revert(self, ruling_id: str, *, actor: str, reason: str) -> Ruling:
        """A production problem pulls a merged ruling. The source-control boundary
        builds the commit that undoes it on main; the ruling moves to reverted, so
        its golden rewrites and its case's join drop out of what is active."""
        with self._tx():
            ruling = self.get(ruling_id)
            profile = ruling.profile["name"]
            who = self._resolve(actor, profile)
            if not who.has("engineer", "expert_lead"):
                raise Refused("role", "reverts are made by engineering or the expert lead")
            self._need_reason(reason)
            self._ref_idle(profile, MAIN)
            self._main_unfenced(profile)
            self._move(ruling, "reverted", "revert", who, reason)
            commit = self._shipping_for().revert(self, profile, ruling_id, self.main_head(profile))
            self._event(profile, "main", {"event": "main", "head": self._tip(profile, commit),
                                          "cause": f"revert:{ruling.id}"})
        return self.get(ruling_id)

    # -- ref moves: reserved against the decision they carry ---------------------

    def ref_move(self, profile: str, ref: str) -> dict | None:
        """Reserve one move of `ref` to where the register's decision puts it now,
        read in the same transaction as the reservation. Commands that change that
        decision (drop, merge, expedite completion, revert) are refused while the
        reservation is held, so a move never carries a stale head. Returns the
        move ({workflow_id, scope, request}), or None if the ref is already there.
        Workflows and people move refs through this one path and scope."""
        with self._tx():
            new = self._desired(profile, ref)
            old = self._projected(profile, ref)
            if new is None or old == new:
                return None
            # The same move again is the same request under the same key, unless that
            # attempt definitely moved nothing (its effect settled as not performed, or
            # its reservation was released before it claimed anything); only then is
            # the next attempt a new request.
            attempt = 0
            while True:
                workflow_id = f"{OUTSIDE_TEMPORAL}/{ref}/{new}/{attempt}"
                effects = self.ledger.effects(workflow_id=workflow_id)
                held = self.ledger.reservation(workflow_id)
                nothing = (all(e.state == "failed" or e.events[-1][:2] in (
                    ("resolved", "refused"), ("resolved", "not_performed")) for e in effects)
                    if effects else held == "released")
                if held is None or not nothing:
                    break
                attempt += 1
            scope = f"git/{profile}/{ref}"
            self.ledger.reserve(scope, workflow_id, {"ref": ref, "old": old or "", "new": new})
            return {"workflow_id": workflow_id, "scope": scope, "request": self.ledger.start_intent(workflow_id)}

    def _desired(self, profile: str, ref: str) -> str | None:
        if ref == MAIN:
            return (self.main_head(profile) or {}).get("commit")
        for (period,) in self._db.execute("SELECT DISTINCT period FROM releases WHERE profile = ? "
                                          "AND period <> 'main'", (profile,)).fetchall():
            rc = self.release_candidate(profile, period)
            if ref == branch(profile, period):
                return rc.head["commit"]
            if ref == pull(profile, period):  # an empty candidate's PR closes: a commit on main saying so
                return self._shipping_for().pr(self, profile, rc)
        raise Refused("unknown_ref", "not a ref the platform moves")

    def _projected(self, profile: str, ref: str) -> str | None:
        """Where the platform last moved `ref`, by its performed effects; main
        starts where it was first observed."""
        last = None
        for effect in self.ledger.effects(scope=f"git/{profile}/{ref}"):
            if effect.request and (effect.state == "succeeded"
                                   or effect.events[-1][:2] == ("resolved", "performed")):
                last = effect.request["new"]
        if last is None and ref == MAIN:
            observed = [e for e in self.main_events(profile) if e["cause"] == "observed"]
            last = observed[0]["head"]["commit"] if observed else None
        return last

    def _ref_idle(self, profile: str, ref: str) -> None:
        scope = f"git/{profile}/{ref}"
        if any(s == scope for s, _ in self.ledger.reserved()) or self.ledger.unsettled(scope=scope):
            raise Refused("ref_busy", f"a move of {ref} is in flight; it carries the head it read")

    def active_rewrites(self, profile: str) -> list[dict]:
        """The golden rewrites in force: those of merged rulings."""
        return sorted((r for ruling in self.rulings(profile, "merged")
                       for r in ruling.content.get("expected_value_revisions", [])),
                      key=lambda r: r["rev_id"])

    def _ship(self, ruling, who, kind, reason):
        replaced = ruling.content.get("supersedes")
        if replaced:
            old = self.get(replaced)
            if old.profile["name"] != ruling.profile["name"] or old.state != "merged":
                raise Refused("supersedes", "a ruling can only supersede a merged ruling in its profile")
            self._move(old, "superseded", "supersede", who, f"replaced by {ruling.id}")
        self._move(ruling, "merged", kind, who, reason)

    def _events(self, profile: str, period: str) -> list[dict]:
        return [json.loads(d) for (d,) in self._db.execute(
            "SELECT document FROM releases WHERE profile = ? AND period = ? ORDER BY id", (profile, period))]

    def _event(self, profile: str, period: str, document: dict) -> None:
        n = len(self._events(profile, period))
        self._db.execute("INSERT INTO releases VALUES (?, ?, ?, ?, ?)", (
            f"{profile}/{period}/{n:06d}", profile, period, canonical_json(document).decode(), self._now()))

    def _shipping_for(self):
        if self._shipping is None:
            raise Refused("no_source_control", "this register has no source-control boundary configured")
        return self._shipping

    def _built(self, profile: str, item: dict, parent: dict) -> dict:
        """The configured boundary builds the commit; what it is, is derived."""
        commit = self._shipping_for().build(self, profile, item, parent)
        if not isinstance(commit, str) or not re.fullmatch(r"[0-9a-f]{40}", commit):
            raise Refused("builder", "a builder names a commit, nothing more")
        return self._tip(profile, commit)

    def _tip(self, profile: str, commit: str) -> dict:
        """A commit, with its tree's ref and its membership derived through the
        source-control boundary (the plugin reads the tree), the membership recorded."""
        found = self._shipping_for().describe(profile, commit)
        try:
            membership = golden_module.membership(found["membership"])
        except (ValueError, KeyError, TypeError) as exc:
            raise Refused("golden", str(exc)) from None
        rec = make_record("golden", {"profile": profile, "digest": digest(membership), "membership": membership})
        self.ledger.put_records([rec])
        return {"commit": commit, "ref": found["ref"], "membership": rec["id"]}

    def _membership(self, tip: dict) -> dict:
        found = self.record(tip["membership"], "golden")
        if found is None or digest(found["membership"]) != found["digest"]:
            raise Refused("golden", "unknown membership")
        return found

    def _joined(self, profile, ruling, below: dict, built: dict) -> None:
        """A ruling's commit changes the membership only by its triggering case
        joining, derived from the ruling; the join is recorded as a change."""
        before, after = self._membership(below), self._membership(built)
        case = ruling.content["triggering_case"]
        if case in {c["case_id"] for c in before["membership"]["cases"]}:
            if after["digest"] != before["digest"]:
                raise Refused("builder", "a ruling's commit changed the membership")
            return
        added = [c for c in after["membership"]["cases"] if c["case_id"] == case]
        change = {"op": "join", "case_id": case, "ruling_id": ruling.id,
                  "strata": added[0]["strata"] if added else {}}
        try:
            expected = golden_module.apply(before["membership"], change)
        except ValueError:
            expected = None
        if expected != after["membership"]:
            raise Refused("builder", "a ruling's commit must join exactly its triggering case")
        self.ledger.put_records([make_record("golden_change", {
            "profile": profile, "proposal": None, "from": before["digest"], "to": after["digest"],
            **change})])

    # -- golden governance -------------------------------------------------

    @_signs
    def sign_founding(self, membership_id: str, *, actor: str, request_id: str) -> dict:
        """One of the founding signatures. Three distinct people, one of them the
        expert lead, adopt one membership, once per profile (EITL-24)."""
        with self._tx():
            found = self.record(membership_id, "golden")
            if found is None:
                raise Refused("unknown_record", membership_id)
            profile = found["profile"]
            who = self._resolve(actor, profile)
            if not who.has(*EXPERTS):
                raise Refused("role", "experts adopt the founding set")
            if self.founding(profile):
                raise Refused("already_adopted", "the founding set is adopted once")
            if who.person in self._founding_status(membership_id)["signers"]:
                raise Refused("once", "each person signs the founding set once")
            self._decide("golden_founding", membership_id, who,
                         "lead" if who.has("expert_lead") else "expert", "approve", "", request_id)
            return self._founding_status(membership_id)

    def founding(self, profile: str) -> str | None:
        """The digest of the adopted founding membership, if there is one."""
        for (ref,) in self._db.execute(
                "SELECT ref FROM decisions WHERE kind = 'golden_founding' ORDER BY seq").fetchall():
            found = self.record(ref, "golden")
            if found["profile"] == profile and self._founding_status(ref)["adopted"]:
                return found["digest"]
        return None

    def _founding_status(self, membership_id) -> dict:
        rows = self._db.execute("SELECT person, capacity FROM decisions WHERE kind = 'golden_founding' "
                                "AND ref = ?", (membership_id,)).fetchall()
        people = {p for p, _ in rows}
        return {"signers": sorted(people), "adopted": len(people) >= golden_module.FOUNDING_QUORUM
                and any(c == "lead" for _, c in rows)}

    @_signs
    def propose_golden_change(self, membership_id: str, *, op: str, case_id: str, strata: dict | None,
                              actor: str, request_id: str) -> str:
        """An expert proposes adding, retiring or re-stamping one case, from a
        governed membership. The register computes the result itself."""
        with self._tx():
            found = self.record(membership_id, "golden")
            if found is None or op not in ("add", "retire", "restamp"):
                raise Refused("golden_change", "a change adds, retires or re-stamps one case of a "
                                               "known membership")
            profile = found["profile"]
            who = self._resolve(actor, profile)
            if not who.has(*EXPERTS):
                raise Refused("role", "experts propose golden changes")
            if not self.golden_governed(profile, found["digest"]):
                raise Refused("golden", "changes start from a governed membership")
            change = {"op": op, "case_id": case_id, "strata": strata or {}, "ruling_id": None,
                      "proposal": new_id("gprop")}
            try:
                after = golden_module.apply(found["membership"], change)
            except (ValueError, KeyError, TypeError) as exc:
                raise Refused("golden_change", str(exc)) from None
            to = make_record("golden", {"profile": profile, "digest": digest(after), "membership": after})
            rec = make_record("golden_change", {"profile": profile, "from": found["digest"],
                                                "to": to["digest"], **change})
            self.ledger.put_records([to, rec])
            self._decide("golden_change", rec["id"], who, "proposer", "approve", "", request_id)
            return rec["id"]

    @_signs
    def sign_golden_change(self, change_id: str, *, actor: str, request_id: str) -> dict:
        """A different expert validates a proposed membership change (EITL-25)."""
        with self._tx():
            change = self.record(change_id, "golden_change")
            if change is None or change["op"] == "join":
                raise Refused("unknown_record", change_id)
            who = self._resolve(actor, change["profile"])
            if not who.has(*EXPERTS):
                raise Refused("role", "experts validate golden changes")
            signers = dict(self._db.execute("SELECT capacity, person FROM decisions WHERE "
                                            "kind = 'golden_change' AND ref = ?", (change_id,)).fetchall())
            if signers.get("proposer") == who.person:
                raise Refused("self_validation", "the proposer can't validate their own change")
            self._decide("golden_change", change_id, who, "validator", "approve", "", request_id)
            return self._golden_change(change)

    def golden_changes(self, profile: str) -> list[dict]:
        out = []
        for (record_id,) in self._db.execute(
                "SELECT id FROM records WHERE kind = 'golden_change' ORDER BY seq").fetchall():
            change = self.record(record_id, "golden_change")
            if change["profile"] == profile:
                out.append(self._golden_change(change))
        return out

    def _golden_change(self, change) -> dict:
        """A change and where it stands: proposed, approved, in a candidate, shipped
        or withdrawn (its commit dropped). A join stands with its ruling."""
        if change["op"] == "join":
            state = self._read(change["ruling_id"]).state
            ok = state in ("validated", "in_release_candidate", "expedited", "merged")
            return {**change, "status": "approved" if ok else "withdrawn", "approved_at": None,
                    "governs": ok}
        rows = self._db.execute("SELECT capacity, at FROM decisions WHERE kind = 'golden_change' "
                                "AND ref = ?", (change["id"],)).fetchall()
        at = dict(rows).get("validator")
        status = "approved" if at else "proposed"
        for profile_, period in self._db.execute(
                "SELECT DISTINCT profile, period FROM releases WHERE profile = ? AND period <> 'main'",
                (change["profile"],)).fetchall():
            events = self._events(profile_, period)
            if any(e["event"] == "dropped" and e["id"] == change["id"] for e in events):
                status = "withdrawn"
            rc = self.release_candidate(profile_, period)
            if change["id"] in rc.included:
                status = "shipped" if rc.merged else "in_candidate"
        return {**change, "status": status, "approved_at": at,
                "governs": status in ("approved", "in_candidate", "shipped")}

    def golden_governed(self, profile: str, membership_digest: str) -> bool:
        """The founding membership, or one reached from it by governed changes:
        signed by a proposer and a different validator, or a ruling's join while
        that ruling stands approved. Withdrawn changes govern nothing."""
        governed = {self.founding(profile)} - {None}
        changes = [c for c in self.golden_changes(profile) if c["governs"]]
        grown = True
        while grown:
            grown = False
            for c in changes:
                if c["from"] in governed and c["to"] not in governed:
                    governed.add(c["to"])
                    grown = True
        return membership_digest in governed

    def deliver_staleness(self, profile: str, month: str, *, actor: str) -> dict:
        """The expert lead's monthly queue: every stale case of main's membership,
        to re-stamp or retire. Delivered once per profile per month: the Schedule
        fires on the weekdays among the 1st to 3rd, its first firing (the first
        business day) delivers, and later firings that month get its receipt."""
        if not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])", month):
            raise Refused("month", "month must be like 2026-11")
        with self._tx():
            who = self._resolve(actor, profile)
            if not who.has("platform"):
                raise Refused("role", "the platform delivers the staleness queue")

            def deliver():
                membership = self._membership(self._observe(profile))
                queue = make_record("staleness_queue", {
                    "profile": profile, "month": month, "membership": membership["digest"],
                    "cases": golden_module.split(membership["membership"])[1]})
                self.ledger.put_records([queue])
                return queue
            return self.ledger.command(f"staleness/{profile}/{month}", "deliver_staleness",
                                       {"profile": profile, "month": month}, deliver)

    def staleness_queue(self, profile: str) -> dict | None:
        """The latest delivered staleness queue for the lead."""
        for (record_id,) in self._db.execute(
                "SELECT id FROM records WHERE kind = 'staleness_queue' ORDER BY seq DESC").fetchall():
            queue = self.record(record_id, "staleness_queue")
            if queue["profile"] == profile:
                return queue
        return None

    # -- invariant proposals ---------------------------------------------------

    def _file_invariant_proposal(self, ruling) -> None:
        """Every approved ruling files a pending invariant proposal for the expert
        lead, who accepts the bright lines (a numeric limit, a never, an always) and
        declines the rest (EITL-17). Whether a statement draws a bright line is the
        lead's judgment, not a pattern's."""
        self.ledger.put_records([make_record("invariant_proposal", {
            "profile": ruling.profile, "ruling_id": ruling.id, "version": ruling.version,
            "subject_id": ruling.subject_id, "statement": ruling.content["statement"]})])

    def invariant_proposals(self, profile: str, *, pending: bool = True) -> list[dict]:
        out = []
        for (record_id,) in self._db.execute(
                "SELECT id FROM records WHERE kind = 'invariant_proposal' ORDER BY seq").fetchall():
            proposal = self.record(record_id, "invariant_proposal")
            row = self._db.execute("SELECT decision FROM decisions WHERE kind = 'invariant_decision' "
                                   "AND ref = ?", (record_id,)).fetchone()
            if proposal["profile"]["name"] == profile and (not pending or row is None):
                out.append({**proposal, "decision": row[0] if row else None})
        return out

    @_signs
    def decide_invariant(self, proposal_id: str, decision: str, *, actor: str, reason: str,
                         request_id: str) -> None:
        """The expert lead accepts or declines a pending invariant proposal."""
        with self._tx():
            proposal = self.record(proposal_id, "invariant_proposal")
            if proposal is None:
                raise Refused("unknown_record", proposal_id)
            who = self._resolve(actor, proposal["profile"])
            if not who.has("expert_lead"):
                raise Refused("role", "the expert lead owns invariants")
            self._need_reason(reason)
            self._decide("invariant_decision", proposal_id, who, "lead", decision, reason, request_id)

    # -- sessions ------------------------------------------------------------
    # A session is anchored to one case, one field and one expert. Everything it
    # starts from is derived here, through the profile's plugin, never supplied:
    # the redacted view, the expert's own verdicts and the approved rulings whose
    # scope covers the case (the start trace, turn 1), and the candidate base.
    # Its turns are insert-only; the expert's decisions (messages, triage, the
    # route, the confirmation, the ruling) are commands with receipts. Sessions
    # aren't workflows: there is no long-lived workspace, only the base and the
    # stored draft, from which every request rebuilds it.

    @contextmanager
    def _plugin(self, profile: str):
        if profile not in self._plugins:
            raise Refused("no_plugin", "no plugin is configured for this profile")
        with closing(self._plugins[profile]()) as plugin:
            yield plugin

    def _vocabulary(self, ref: dict) -> dict:
        triage = self._profile(ref).triage
        if triage is None:
            raise Refused("no_triage", "the profile declares no triage vocabulary")
        return triage

    def record_verdict(self, profile: str, case_id: str, field: str, verdict: str, *, run: str, actor: str,
                       request_id: str) -> None:
        """The expert's grade of one field of a case in one run of the target,
        right or wrong, as the host review tool reports it."""
        with self._tx():
            prof = self._latest_profile(profile)
            who = self._resolve(actor, prof.name)
            if not who.has(*EXPERTS):
                raise Refused("role", "experts grade cases")
            if verdict not in FIELD_VERDICTS or field not in self._vocabulary(prof.ref)["fields"]:
                raise Refused("verdict", f"a verdict is one of {FIELD_VERDICTS} on a field the profile grades")
            self._case_view(prof.name, case_id, actor)
            self._decide("field_verdict", canonical_json({"profile": prof.name, "case_id": case_id,
                                                          "run": _run(run), "field": field}).decode(),
                         who, "expert", verdict, "", request_id)

    def _case_view(self, profile: str, case_id, actor: str) -> dict:
        if not isinstance(case_id, str) or not case_id:
            raise Refused("no_case", "a session is anchored to a case")
        with self._plugin(profile) as plugin:
            try:
                view = plugin.get_case(case_id, actor=actor)
            except PluginRefused as refused:
                raise Refused("case", f"the profile's plugin refused the case: {refused.code}") from None
        if not isinstance(view, dict) or view.get("case_id") != case_id or not isinstance(view.get("view"), dict):
            raise Refused("case", "the plugin returned another case")
        return view

    def open_session(self, profile: str, case_id: str, field: str, *, run: str, actor: str,
                     request_id: str) -> str:
        """Open a session on one field of one case in one run, for the expert asking.
        Refused with no case, a case the profile's plugin doesn't hold, a redacted
        view that doesn't show every scope dimension the profile declares, or a
        person who isn't an expert in the profile. Another expert opens their own."""
        def change():
            prof = self._latest_profile(profile)
            who = self._resolve(actor, prof.name)
            if not who.has(*EXPERTS):
                raise Refused("role", "only an expert in the profile opens a session")
            if field not in self._vocabulary(prof.ref)["fields"]:
                raise Refused("field", "a session works one field the profile grades")
            view = self._case_view(prof.name, case_id, actor)
            if missing := [d for d in prof.scope_dimensions if d not in view["view"]]:
                raise Refused("view", f"the redacted view doesn't show {', '.join(missing)}: rulings in "
                                      "scope can't be told")
            base = self._session_base(prof.name)
            session_id = new_id("ses")
            self._db.execute("INSERT INTO sessions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)", (
                session_id, prof.name, prof.version, case_id, field, _run(run), who.person, base["commit"],
                base["ref"], self._now()))
            self._add_turn(session_id, "platform", "start", {
                "view": view, "verdicts": self._verdicts(prof.name, case_id, run, who.person),
                "rulings": self._rulings_covering(prof.name, view["view"])})
            return session_id
        with self._tx():
            return self.ledger.command(request_id, "open_session", {
                "profile": profile, "case_id": case_id, "field": field, "run": run, "actor": actor}, change)

    def _session_base(self, profile: str) -> dict:
        """Target main plus the release candidate and the validated changes that
        would stack on it. With no source control configured, the plugin's own
        source tree."""
        if self._shipping is not None:
            return {k: v for k, v in self._release_base(profile).items() if k != "membership"}
        with self._plugin(profile) as plugin:
            return {"commit": None, "ref": plugin.describe()["source_ref"]}

    def _verdicts(self, profile: str, case_id: str, run: str, person: str) -> list[dict]:
        """This expert's verdicts on this case in this run, and nothing else."""
        return [{"field": json.loads(ref)["field"], "verdict": verdict, "at": at}
                for ref, verdict, at in self._db.execute(
                    "SELECT ref, decision, at FROM decisions WHERE kind = 'field_verdict' AND person = ? "
                    "AND json_extract(ref, '$.profile') = ? AND json_extract(ref, '$.case_id') = ? "
                    "AND json_extract(ref, '$.run') = ? ORDER BY seq", (person, profile, case_id, run))]

    def _approved(self, profile: str) -> list[Ruling]:
        return [r for r in self.rulings(profile) if r.state in APPROVED]

    def _rulings_covering(self, profile: str, view: dict) -> list[dict]:
        return [{"id": r.id, "state": r.state, "statement": r.content["statement"], "scope": r.content["scope"]}
                for r in self._approved(profile) if sessions_module.covers(r.content.get("scope", {}), view)]

    def session(self, session_id: str, *, actor: str) -> dict:
        """A session as stored: anchor, base, the transcript and the stored draft.
        Experts in the profile may read it (a validator reads the author's)."""
        with self._snapshot():
            found = self._session(session_id)
            if not self._resolve(actor, found["profile"]).has(*EXPERTS):
                raise Refused("role", "experts in the profile read sessions")
            return found

    def _session(self, session_id: str) -> dict:
        row = self._db.execute("SELECT profile, profile_version, case_id, field, expert, base_commit, base_ref, "
                               "run FROM sessions WHERE id = ?", (session_id,)).fetchone()
        if row is None:
            raise Refused("unknown_session", "no such session")
        turns = [{"id": f"{session_id}/{n}", "n": n, "role": role, "kind": kind, "body": json.loads(body), "at": at}
                 for n, role, kind, body, at in self._db.execute(
                     "SELECT n, role, kind, body, at FROM turns WHERE session_id = ? ORDER BY n", (session_id,))]
        # The current confirmation is a yes nothing has changed since (no later triage
        # or restatement); the stored patch is the latest draft after it. A new
        # triage or restatement supersedes both, so an old draft never carries over.
        decided = [t for t in turns if t["kind"] in ("triage", "restatement", "confirmation")]
        current = decided[-1] if decided and decided[-1]["kind"] == "confirmation" else None
        drafts = [t["body"]["patches"] for t in turns if current and t["kind"] == "draft" and t["n"] > current["n"]]
        return {"id": session_id, "profile": row[0], "profile_version": row[1], "case_id": row[2],
                "field": row[3], "run": row[7], "expert": row[4], "base": {"commit": row[5], "ref": row[6]},
                "turns": turns, "confirmation": current, "patches": drafts[-1] if drafts else []}

    def _own_session(self, session_id: str, actor: str) -> tuple[dict, Identity]:
        """One expert per session: only the expert who opened it acts in it."""
        found = self._session(session_id)
        who = self._resolve(actor, found["profile"])
        if who.person != found["expert"] or not who.has(*EXPERTS):
            raise Refused("one_expert", "one expert per session: open your own session on this case")
        return found, who

    @staticmethod
    def _latest(found: dict, kind: str) -> dict | None:
        return next((t for t in reversed(found["turns"]) if t["kind"] == kind), None)

    def _add_turn(self, session_id: str, role: str, kind: str, body: dict) -> dict:
        n = 1 + (self._db.execute("SELECT max(n) FROM turns WHERE session_id = ?", (session_id,)).fetchone()[0]
                 or 0)
        at = self._now()
        self._db.execute("INSERT INTO turns VALUES (?, ?, ?, ?, ?, ?)",
                         (session_id, n, role, kind, canonical_json(body).decode(), at))
        return {"id": f"{session_id}/{n}", "n": n, "role": role, "kind": kind, "body": body, "at": at}

    def _superseding(self, found: dict, turn: dict) -> dict:
        """A new triage or restatement takes back the current yes and every draft
        after it. Nothing is deleted: a turn names them (recoverable from the
        transcript by id), and the command's result reports it."""
        confirmation = found["confirmation"]
        if confirmation is None:
            return turn
        taken = {"by": turn["id"], "confirmation": confirmation["id"],
                 "drafts": [t["id"] for t in found["turns"] if t["kind"] == "draft" and t["n"] > confirmation["n"]]}
        self._add_turn(found["id"], "platform", "superseded", taken)
        return {**turn, "superseded": taken}

    def _require_routed(self, found: dict, triage: dict) -> None:
        """The triage is what the session profile's routing gives its words: the
        shared policy, checked again wherever a yes or a ruling relies on it."""
        vocabulary = self._vocabulary({"name": found["profile"], "version": found["profile_version"]})
        try:
            routed = sessions_module.triage(vocabulary, triage["verdict"], triage["cause"])
        except (KeyError, TypeError, ValueError):
            routed = None
        candidates = routed["candidate_routes"] if routed else []
        if not routed or triage["matching_rules"] != routed["triage"]["matching_rules"] or (
                triage["resolved_route"] != candidates[0] if len(candidates) == 1
                else triage["resolved_route"] not in candidates):
            raise Refused("triage", "the triage isn't what the profile's routing gives its classification")

    def workspace(self, session_id: str, *, actor: str) -> sessions_module.Snapshot:
        """What the session assistant may see for one request, rebuilt from the base
        and the stored draft: the start's redacted view, the approved rulings that
        cover the case now, the behaviour-defining artifacts at the base."""
        with self._snapshot():
            found, _ = self._own_session(session_id, actor)
            start = found["turns"][0]["body"]
            rulings = self._rulings_covering(found["profile"], start["view"]["view"])
        return sessions_module.Snapshot(start["view"], rulings, self._artifacts(found, actor), found["patches"])

    def _artifacts(self, found: dict, actor: str) -> dict:
        with self._plugin(found["profile"]) as plugin:
            return plugin.get_artifacts(found["base"]["ref"], actor=actor)

    def say(self, session_id: str, text: str, *, actor: str, request_id: str) -> dict:
        """The expert says something in their session."""
        return self.turn(session_id, "expert", "message", {"text": text}, actor=actor, request_id=request_id)

    def turn(self, session_id: str, role: str, kind: str, body: dict, *, actor: str, request_id: str) -> dict:
        """Add a message, a tool call, a restatement or a draft patch to the actor's
        session; the assistant's turns are added on its expert's behalf. A
        restatement or a draft needs a triage resolved to a ruling, and a draft's
        patches must be of the route's kinds, inside the profile's allowlist,
        against the base. Triage and confirmation have their own commands."""
        def change():
            found, _ = self._own_session(session_id, actor)
            if (role, kind) not in TURNS:
                raise Refused("turn", f"no {kind} turn from the {role} here")
            if len(canonical_json(body)) > MAX_TURN_BYTES:
                raise Refused("too_large", f"a turn holds at most {MAX_TURN_BYTES} bytes")
            checked = self._turn_body(found, kind, body, actor)
            if kind != "restatement":
                return self._add_turn(session_id, role, kind, checked)
            latest, triage = self._latest(found, "restatement"), self._latest(found, "triage")
            if latest and latest["body"]["statement"] == checked["statement"] and latest["n"] > triage["n"]:
                # The same ruling restated again: said, but nothing is taken back.
                return {**self._add_turn(session_id, role, "message", {"text": checked["text"]}),
                        "same_as": latest["id"]}
            return self._superseding(found, self._add_turn(session_id, role, kind, checked))
        with self._tx():
            return self.ledger.command(request_id, "turn", {"session": session_id, "role": role, "kind": kind,
                                                            "body": body, "actor": actor}, change)

    def _turn_body(self, found: dict, kind: str, body, actor: str) -> dict:
        text = lambda v: isinstance(v, str) and v.strip() != ""  # noqa: E731
        if kind == "message" and isinstance(body, dict) and set(body) == {"text"} and text(body["text"]):
            return body
        if kind == "tool" and isinstance(body, dict) and set(body) == {"call", "output"}:
            return body
        if kind == "context" and isinstance(body, dict) and body and set(body) <= {
                "omitted", "stopped", "needed", "budget"}:
            return body
        route = (self._latest(found, "triage") or {"body": {"triage": {}}})["body"]["triage"].get("resolved_route")
        if kind in ("restatement", "draft") and not sessions_module.patch_kinds(route):
            raise Refused("triage_first", "triage comes first: resolve it to a ruling before proposing or patching")
        if kind == "draft" and found["confirmation"] is None:
            raise Refused("confirm_first", "confirmation before code: the expert says yes to the restated "
                                           "ruling before any patch is drafted")
        if kind == "restatement" and isinstance(body, dict) and set(body) == {"text", "statement"}:
            if not (statement := sessions_module.statement(body["statement"])) or not text(body["text"]):
                raise Refused("statement", "a ruling is restated as one line ending in a full stop, question "
                                           f"or exclamation mark, at most {sessions_module.MAX_STATEMENT} characters")
            return {"text": body["text"], "statement": statement}
        if kind == "draft" and isinstance(body, dict) and set(body) == {"patches"} and isinstance(
                body["patches"], list):
            artifacts = self._artifacts(found, actor)
            prof = self._profile({"name": found["profile"], "version": found["profile_version"]})
            for patch in body["patches"]:
                if not (isinstance(patch, dict) and set(patch) == {"kind", "path", "base_digest", "content"}
                        and patch["path"] in artifacts and prof.allows_path(patch["path"])
                        and patch["kind"] == artifacts[patch["path"]]["kind"]
                        and patch["base_digest"] == artifacts[patch["path"]]["digest"]
                        and isinstance(patch["content"], str)
                        and len(patch["content"].encode()) <= sessions_module.MAX_PATCH_BYTES):
                    raise Refused("draft", "a draft patches an allowlisted file against the session's base")
                if patch["kind"] not in sessions_module.patch_kinds(route):
                    raise Refused("draft", f"the resolved route {route} doesn't patch {patch['kind']}")
            if len({p["path"] for p in body["patches"]}) != len(body["patches"]):
                raise Refused("draft", "one patch per file")
            return body
        raise Refused("turn", f"a malformed {kind} turn")

    def classify(self, session_id: str, verdict: str, cause: str, *, actor: str, request_id: str) -> dict:
        """The expert's triage of the session's field, in the profile's vocabulary.
        Every routing rule is evaluated: one distinct route resolves; none or
        several is clarification_required, and nothing is created until the
        expert reclassifies or picks one of the candidate routes."""
        def change():
            found, _ = self._own_session(session_id, actor)
            vocabulary = self._vocabulary({"name": found["profile"], "version": found["profile_version"]})
            try:
                result = sessions_module.triage(vocabulary, verdict, cause)
            except ValueError as exc:
                raise Refused("vocabulary", str(exc)) from None
            body = {"profile_version": found["profile_version"], **result}
            latest = self._latest(found, "triage")
            if latest and latest["body"] == body and result["triage"]["resolved_route"]:
                return latest  # the same classification again: nothing changes
            return self._superseding(found, self._add_turn(session_id, "expert", "triage", body))
        with self._tx():
            return self.ledger.command(request_id, "classify", {"session": session_id, "verdict": verdict,
                                                                "cause": cause, "actor": actor}, change)

    def resolve_route(self, session_id: str, route: str, *, actor: str, request_id: str) -> dict:
        """The expert picks one of the candidate routes of a triage that matched
        rules routing to different artifacts. Rule order never picks one."""
        def change():
            found, _ = self._own_session(session_id, actor)
            latest = self._latest(found, "triage")
            if latest is None or latest["body"]["triage"]["resolved_route"] is not None:
                raise Refused("not_clarifying", "only a triage that needs clarification takes a route")
            if route not in latest["body"]["candidate_routes"]:
                raise Refused("route", "pick one of the candidate routes, or reclassify")
            body = latest["body"]
            return self._add_turn(session_id, "expert", "triage",
                                  {**body, "triage": {**body["triage"], "resolved_route": route}})
        with self._tx():
            return self.ledger.command(request_id, "resolve_route",
                                       {"session": session_id, "route": route, "actor": actor}, change)

    def confirm(self, session_id: str, *, restatement: int, actor: str, request_id: str) -> dict:
        """The expert's explicit yes to the restated one-sentence ruling they saw
        (`restatement`, its turn number). It must be the latest restatement, made
        under the triage in force; the confirmation records both."""
        def change():
            found, _ = self._own_session(session_id, actor)
            latest, triage = self._latest(found, "restatement"), self._latest(found, "triage")
            if latest is None or latest["n"] != restatement or triage["n"] > latest["n"]:
                raise Refused("stale_restatement", "confirm the latest restatement, made under the current triage")
            if found["confirmation"] and found["confirmation"]["body"]["restatement"] == restatement:
                return found["confirmation"]  # the same yes again: nothing changes
            self._require_routed(found, triage["body"]["triage"])
            return self._add_turn(session_id, "expert", "confirmation", {
                "restatement": latest["n"], "statement": latest["body"]["statement"],
                "triage": triage["body"]["triage"]})
        with self._tx():
            return self.ledger.command(request_id, "confirm", {"session": session_id, "restatement": restatement,
                                                               "actor": actor}, change)

    def draft_ruling(self, session_id: str, *, scope: dict, actor: str, request_id: str,
                     supersedes: str | None = None) -> str:
        """The session's ruling: its confirmed statement and triage, the case, the
        stored draft's patches, and the register's conflict review. Only after a
        confirmation that nothing has superseded since."""
        def change():
            found, who = self._own_session(session_id, actor)
            confirmation = found["confirmation"]
            if confirmation is None:
                raise Refused("unconfirmed", "the expert confirms the restated ruling before it is drafted")
            content = {"statement": confirmation["body"]["statement"], "scope": scope,
                       "triggering_case": found["case_id"], "triage": confirmation["body"]["triage"],
                       "confirmation_turn": confirmation["id"],
                       "patches": sessions_module.ruling_patches(found["patches"]),
                       "expected_value_revisions": [], "conflict_review": None, "dry_runs": [], "evidence": None,
                       "supersedes": supersedes}
            content["conflict_review"] = self._conflict_review(None, self._checked(content))
            return self._create(found["profile"], content, who.person)
        with self._tx():
            return self.ledger.command(request_id, "draft_ruling", {
                "session": session_id, "scope": scope, "actor": actor, "supersedes": supersedes}, change)

    def review_conflicts(self, ruling_id: str, *, subject_id: str, actor: str) -> Ruling:
        """The author records the register's current conflict review in the draft
        they saw (`subject_id`), in one transaction with the check."""
        with self._tx():
            ruling = self.get(ruling_id)
            if subject_id != ruling.subject_id:
                raise StaleSubject("the subject changed since it was viewed; review it again")
            self._edit(ruling, ruling.content | {
                "conflict_review": self._conflict_review(ruling_id, ruling.content)}, actor)
        return self.get(ruling_id)

    def _conflict_review(self, ruling_id: str | None, content: dict) -> dict:
        """Against every approved ruling of the profile but this one, validated and
        not yet shipped included, at the base of the session the ruling's
        confirmation was given in (its pinned candidate base)."""
        session_id = content["confirmation_turn"].rsplit("/", 1)[0]
        found = self._session(session_id)
        approved = [{"id": r.id, "state": r.state, "statement": r.content["statement"],
                     "scope": r.content["scope"], "paths": [p["path"] for p in r.content.get("patches", [])]}
                    for r in self._approved(found["profile"]) if r.id != ruling_id]
        return sessions_module.conflict_review(found["base"]["ref"], content.get("scope") or {},
                                               self._artifacts(found, found["expert"]), approved)

    def _stands_on_confirmation(self, author: str, profile: str, content: dict) -> None:
        turn_id = content.get("confirmation_turn")
        session_id, _, n = turn_id.rpartition("/") if isinstance(turn_id, str) else ("", "", "")
        row = self._db.execute(
            "SELECT t.body FROM turns t JOIN sessions s ON s.id = t.session_id WHERE s.id = ? AND t.n = ? "
            "AND t.kind = 'confirmation' AND s.expert = ? AND s.profile = ? AND s.case_id = ?",
            (session_id, int(n) if n.isdigit() else -1, author, profile, content.get("triggering_case"))).fetchone()
        body = json.loads(row[0]) if row else {}
        if not row or body["statement"] != content.get("statement") or body["triage"] != content.get("triage"):
            raise Refused("confirmation", "a ruling stands on its author's recorded confirmation of exactly its "
                                          "statement and triage, in their own session on its case")
        if (self._session(session_id)["confirmation"] or {}).get("id") != turn_id:
            raise Refused("unconfirmed", "the confirmation isn't current: the session's triage or restatement "
                                         "changed since; confirm again")
        self._require_routed(self._session(session_id), body["triage"])
        route = body["triage"]["resolved_route"]
        if not content.get("patches"):
            raise Refused("no_patch", f"a ruling on the route {route} carries at least one patch: draft it in "
                                      "the session after the yes")
        if outside := {p.get("kind") for p in content.get("patches") or []} - sessions_module.patch_kinds(route):
            raise Refused("route", f"the confirmed route {route} doesn't patch {', '.join(sorted(map(str, outside)))}")

    def grant_full_case(self, session_id: str, *, actor: str, request_id: str) -> str:
        """A full-case grant for the session's expert and case only, issued by the
        plugin at most once per request. The token goes to the expert's screen; it
        never enters the register, the transcript or the assistant."""
        with self._snapshot():
            found, who = self._own_session(session_id, actor)
        with self._plugin(found["profile"]) as plugin:
            return issue_grant(self.ledger, lambda: plugin.grant_full_case(found["case_id"], actor=actor),
                               case_id=found["case_id"], actor=who.person, request_id=request_id)

    # -- evidence ----------------------------------------------------------
    # The gate reads through these, inside the command's own transaction.

    def record(self, record_id: str, kind: str) -> dict | None:
        row = self._db.execute("SELECT kind, body FROM records WHERE id = ?", (record_id,)).fetchone()
        if row is None or row[0] != kind:
            return None
        body = json.loads(row[1])
        if canonical_json(body).decode() != row[1] or not record_id_ok(body) or body["kind"] != kind:
            raise Refused("corrupt_register", f"record {record_id} does not match its id")
        return body

    def find_record(self, kind: str, field: str, value) -> str | None:
        """The latest record of a kind whose field (a dotted path) equals value."""
        for (record_id,) in self._db.execute(
                "SELECT id FROM records WHERE kind = ? ORDER BY seq DESC", (kind,)).fetchall():
            found = self.record(record_id, kind)
            for part in field.split("."):
                found = found.get(part) if isinstance(found, dict) else None
            if found == value:
                return record_id
        return None

    def profile_document(self, name: str, version: int) -> dict | None:
        row = self._db.execute("SELECT document FROM profiles WHERE name = ? AND version = ?",
                               (name, version)).fetchone()
        return json.loads(row[0]) if row else None

    def ruling_content(self, ruling_id: str, version: int) -> dict | None:
        row = self._db.execute("SELECT content FROM versions WHERE ruling_id = ? AND version = ?",
                               (ruling_id, version)).fetchone()
        return json.loads(row[0]) if row else None

    def revision(self, rev_id: str, content_hash: str) -> dict | None:
        """A materialised revision, the manifest it was materialised from, and the
        capacities that signed that manifest."""
        for (body,) in self._db.execute("SELECT body FROM records WHERE kind = 'revision'"):
            rev = json.loads(body)
            if rev["rev_id"] == rev_id and rev["content_hash"] == content_hash:
                return {"revision": rev, "manifest": self.record(rev["manifest_id"], "revision_manifest"),
                        "signers": self._revision_signers(rev["manifest_id"])}
        return None

    def grading_for(self, operation_id: str, answer_key_ref: str) -> dict | None:
        for (record_id,) in self._db.execute(
                "SELECT id FROM records WHERE kind = 'grading' ORDER BY seq").fetchall():
            grading = self.record(record_id, "grading")
            if grading["operation_id"] == operation_id and grading["answer_key_ref"] == answer_key_ref:
                return grading
        return None

    def tripwire_cleared(self, subject_id: str) -> bool:
        return self._db.execute(
            "SELECT 1 FROM decisions WHERE kind = 'tripwire_clearance' AND ref = ?", (subject_id,)
        ).fetchone() is not None

    def unsettled_effects(self, workflow_id: str) -> list[str]:
        return [e.key for e in self.ledger.unsettled(workflow_id=workflow_id)]

    def submissions(self, operation_ids) -> dict[str, str]:
        return self.ledger.submissions(set(operation_ids))

    def unsettled_under(self, keys) -> list[str]:
        return [e.key for e in self.ledger.unsettled_under(keys)]

    def now(self) -> datetime:
        return self._clock()

    def record_evidence(self, records: list[dict], *, request_id: str) -> list[str]:
        """Attach evidence records, exactly once per request id (a workflow command)."""
        for rec in records:
            if not record_id_ok(rec) or rec.get("kind") not in EVIDENCE_KINDS:
                raise Refused("evidence", "records are content-addressed evidence of a known kind")
        return self.ledger.command(request_id, "record_evidence", [r["id"] for r in records],
                                   lambda: (self.ledger.put_records(records), [r["id"] for r in records])[1])

    @_signs
    def adjudicate(self, reviewer_record_id: str, case_id: str, label: str, *,
                   actor: str, reason: str, request_id: str) -> None:
        """An expert settles a cannot-judge label, bound to that exact regression
        (one case's expected answer) in that exact reviewer record."""
        with self._tx():
            reviewed = self.record(reviewer_record_id, "reviewer")
            if reviewed is None:
                raise Refused("unknown_record", reviewer_record_id)
            found = self._reviewer_label(reviewed, case_id)
            if found != "cannot_judge":
                raise Refused("adjudication", f"only cannot_judge is adjudicated, not {found}")
            ruling = self.get(reviewed["ruling_id"])
            who = self._resolve(actor, ruling.profile)
            if not who.has(*EXPERTS):
                raise Refused("role", "only experts adjudicate")
            self._need_reason(reason)
            self._decide("adjudication", f"{reviewer_record_id}#{case_id}", who,
                         "expert", label, reason, request_id)

    @_signs
    def sign_revision(self, manifest_id: str, *, capacity: str, actor: str, request_id: str) -> set:
        """Author, then a different validator, each sign one proposed revision manifest.

        Everything the signature authorises is derived from the manifest's own
        evaluation, never taken from the manifest: that the case regressed there
        and exactly which criteria, the expected answer it was graded against,
        and its label, from that evaluation's reviewer record (or an expert's
        adjudication of a cannot_judge label in it)."""
        with self._tx():
            manifest = self.record(manifest_id, "revision_manifest")
            if manifest is None:
                raise Refused("unknown_record", manifest_id)
            if len(manifest["regressions"]) != 1:
                raise Refused("batch", "one regression per signature")
            (regression,) = manifest["regressions"]
            ctx = self.record(manifest["evaluation_id"], "evaluation")
            if ctx is None or ctx["ruling"]["id"] != manifest["ruling_id"] or not self.is_original(ctx):
                raise Refused("not_this_comparison", "the manifest must name its ruling's own evaluation, "
                                                     "graded against its checks' base")
            ruling = self.get(manifest["ruling_id"])
            who = self._resolve(actor, ruling.profile)
            if not who.has(*EXPERTS):
                raise Refused("role", "only experts sign expected-value changes")
            case = regression["case_id"]
            baseline = self.record(ctx["baseline_id"], "baseline")
            if (manifest["old"] != baseline["expected_revisions"].get(case)
                    or manifest["policy_version"] != ctx["policy"]["version"]):
                raise Refused("not_this_comparison", "the old revision or policy is not the evaluation's")
            if sorted(regression["criteria"]) != self._regressed(ctx, case):
                raise Refused("incomplete", "a revision covers every criterion that regressed on its case")
            label = self._label(ctx, case)
            if label != "intended" or manifest["label"] != "intended":
                raise Refused("not_intended", f"a {label} regression can't be signed away")
            if capacity == "validator" and who.person == ruling.author:
                raise Refused("self_validation", "the author can't validate their own revision")
            if capacity == "author" and who.person != ruling.author:
                raise Refused("role", "only the ruling's author signs as author")
            if capacity in self._revision_signers(manifest_id) or (
                    capacity == "validator" and "author" not in self._revision_signers(manifest_id)):
                raise Refused("revision_signature", "author signs first, each capacity once")
            self._decide("revision_signature", manifest_id, who, capacity, "approve", "", request_id)
            return self._revision_signers(manifest_id)

    def revision_signatures(self, manifest_id: str) -> list[dict]:
        """Who signed a manifest, for the target that materialises it."""
        return [{"person": person, "capacity": capacity} for person, capacity in self._db.execute(
            "SELECT person, capacity FROM decisions WHERE kind = 'revision_signature' AND ref = ? "
            "ORDER BY seq", (manifest_id,))]

    def record_revision(self, manifest_id: str, *, rev_id: str, content_hash: str,
                        answer_key_ref: str, request_id: str) -> dict:
        """The target materialised exactly the signed revision; record its reference."""
        def change():
            manifest = self.record(manifest_id, "revision_manifest")
            if manifest is None or self._revision_signers(manifest_id) != {"author", "validator"}:
                raise Refused("unsigned_revision", "both signatures come before materialising")
            if content_hash != manifest["new_content_hash"]:
                raise Refused("changed_revision", "the materialised revision is not the one signed")
            rev = make_record("revision", {"rev_id": rev_id, "content_hash": content_hash,
                                      "manifest_id": manifest_id, "answer_key_ref": answer_key_ref,
                                      "ruling_id": manifest["ruling_id"],
                                      "policy_version": manifest["policy_version"]})
            self.ledger.put_records([rev])
            return rev
        with self._tx():
            return self.ledger.command(request_id, "record_revision",
                                       [manifest_id, rev_id, content_hash, answer_key_ref], change)

    @_signs
    def clear_tripwire(self, ruling_id: str, *, subject_id: str, actor: str, reason: str,
                       request_id: str) -> None:
        """The expert lead's review of a tripped tripwire, on the subject they saw."""
        with self._tx():
            ruling = self.get(ruling_id)
            who = self._resolve(actor, ruling.profile)
            if not who.has("expert_lead"):
                raise Refused("role", "only the expert lead clears a tripwire")
            if subject_id != ruling.subject_id:
                raise StaleSubject("the subject changed since it was viewed; review it again")
            self._need_reason(reason)
            self._decide("tripwire_clearance", subject_id, who, "lead", "clear", reason, request_id)

    def _decide(self, kind, ref, who, capacity, decision, reason, request_id):
        if not isinstance(request_id, str) or not request_id:
            raise Refused("request_id", "a request id is required")
        if self._db.execute("SELECT 1 FROM decisions WHERE request_id = ?", (request_id,)).fetchone():
            raise Refused("replayed_request", "this request was already used")
        self._db.execute(
            "INSERT INTO decisions (request_id, kind, ref, person, capacity, decision, reason, at, "
            "authentication) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (request_id, kind, ref, who.person, capacity, decision, reason, self._now(),
             None if kind in UNSIGNED_DECISIONS else self._signed_in(who)))

    def _revision_signers(self, manifest_id) -> set:
        return {c for (c,) in self._db.execute(
            "SELECT capacity FROM decisions WHERE kind = 'revision_signature' AND ref = ?",
            (manifest_id,))}

    @staticmethod
    def _reviewer_label(reviewed, case_id) -> str | None:
        for item in reviewed["labels"]:
            if item["case_id"] == case_id:
                return item["label"]
        return None

    def is_original(self, ctx: dict) -> bool:
        """Graded against the base its own checks ran from: not a regrade, whatever it says."""
        def need(record_id, kind):
            found = self.record(record_id, kind)
            if found is None:
                raise ValueError(record_id)
            return found
        try:
            return ctx["answer_key_ref"] == comparison_base(need, ctx)
        except (ValueError, KeyError):
            return False

    def _regressed(self, ctx: dict, case: str) -> list[str]:
        """The criteria that regressed on this case, recomputed from the evaluation's arms."""
        policy = Policy.from_document(self.profile_document(**ctx["profile"])["evaluation"])
        pairs = []
        for kind, arm_id in (("baseline", ctx["baseline_id"]), ("candidate", ctx["candidate_evidence_id"])):
            arm = self.record(arm_id, kind)
            pairs.append(arm_results(arm, [self.record(g, "grading") for g in arm["grading_ids"]]))
        crits = [c["id"] for c in policy.required]
        return sorted(c for (_, c), (cls, _) in classify_plan([case], crits, *pairs).items()
                      if cls == REGRESSION)

    def _label(self, ctx: dict, case: str) -> str | None:
        """The case's label in this evaluation: an expert's adjudication of a
        cannot_judge label, else the reviewer's shown label. Only a reviewer
        record the evaluation pins, about this ruling and these two arms, counts."""
        for reviewer_id in ctx["reviewer_record_ids"]:
            reviewed = self.record(reviewer_id, "reviewer")
            if (reviewed is None or not reviewed["shown"]
                    or reviewed["ruling_id"] != ctx["ruling"]["id"]
                    or reviewed["baseline_id"] != ctx["baseline_id"]
                    or reviewed["candidate_evidence_id"] != ctx["candidate_evidence_id"]):
                continue
            label = self._reviewer_label(reviewed, case)
            row = self._db.execute(
                "SELECT decision FROM decisions WHERE kind = 'adjudication' AND ref = ?",
                (f"{reviewer_id}#{case}",)).fetchone()
            if label == "cannot_judge" and row:
                return row[0]
            if label in LABELS:
                return label
        return None

    # -- internals ---------------------------------------------------------

    def _now(self) -> str:
        return timestamp(self._clock())

    def _resolve(self, actor: str, profile) -> Identity:
        """Who `actor` is in a profile: a version (`{name, version}`, the subject's)
        or a name (its latest version). An adapter reporting groups gets its roles
        from that version's bindings."""
        ref = dict(profile) if isinstance(profile, Mapping) else None
        try:
            who = self._identities.resolve(actor, ref["name"] if ref else profile)
        except UnknownIdentity:
            raise Refused("identity", "unknown identity") from None
        if ref is None:
            row = self._db.execute("SELECT max(version) FROM profiles WHERE name = ?", (profile,)).fetchone()
            ref = {"name": profile, "version": row[0]}
        if who.groups is not None:
            document = self.profile_document(ref["name"], ref["version"]) if ref["version"] else None
            who = replace(who, roles=roles_from((document or {}).get("access"), who.groups))
        return replace(who, profile=ref)

    def _signed_in(self, who: Identity) -> str:
        """The one signing boundary, for signatures and signed decisions alike:
        the audit record kept with the row. Under the default policy the request's
        attestation is consumed (once, unexpired), and must be for this session,
        the intent the running command signs, this profile version, a principal the
        identity adapter maps to this person, and the profile's required level."""
        if self._signing_policy is DEVELOPMENT_SIGNING:
            return audit_json({"policy": DEVELOPMENT_SIGNING.name})
        refuse = Refused("step_up", "a signature needs a fresh sign-in at the profile's level, for exactly "
                                    "what is being signed")
        policy = self._signing_policy
        found = policy.consume(who.attestation) if policy is not None and who.attestation else None
        if found is None:
            raise refuse
        person_of = getattr(self._identities, "person_of", None)
        level = ((self.profile_document(who.profile["name"], who.profile["version"]) or {}).get("access")
                 or {}).get("sign_level") if who.profile and who.profile.get("version") else None
        if (found["intent"] != self._intent or found["session"] != who.session
                or not _same_profile(found["profile"], who.profile) or person_of is None
                or person_of(found["iss"], found["sub"]) != who.person
                or (level is not None and level not in found["levels"])
                or self._db.execute("SELECT 1 FROM signing_uses WHERE attestation = ?", (found["id"],)).fetchone()):
            raise refuse
        self._db.execute("INSERT INTO signing_uses VALUES (?, ?)", (found["id"], self._now()))
        return audit_json({k: found[k] for k in AUDIT} | {"level": level})

    def _profile(self, ref: dict) -> Profile:
        (document,) = self._db.execute(
            "SELECT document FROM profiles WHERE name = ? AND version = ?",
            (ref["name"], ref["version"]),
        ).fetchone()
        return Profile.from_document(json.loads(document))

    def _checked(self, content: dict) -> dict:
        if errors := shape_errors(content):
            raise Refused("schema", "; ".join(errors))
        return normalise(content)

    def _manifest(self, ruling: Ruling) -> dict:
        """The one approval subject: shown to signers, signed, and given to every gate.

        The stored manifest bytes must be exactly the canonical manifest of the
        current version, and the subject id their hash; any divergence refuses.
        """
        row = self._db.execute(
            "SELECT manifest FROM subjects WHERE subject_id = ?", (ruling.subject_id,)
        ).fetchone()
        expected = canonical_json(subject_manifest(
            ruling.id, ruling.version, ruling.author, ruling.profile, ruling.content)).decode()
        if row is None or row[0] != expected or digest_bytes(row[0].encode()) != ruling.subject_id:
            raise Refused("corrupt_register",
                          f"{ruling.id} v{ruling.version} does not match its subject")
        return json.loads(row[0])

    def _put_version(self, ruling_id, version, author, profile, content) -> str:
        self._stands_on_confirmation(author, profile["name"], content)
        manifest = subject_manifest(ruling_id, version, author, profile, content)
        subject_id = digest(manifest)
        self._db.execute(
            "INSERT INTO subjects VALUES (?, ?)", (subject_id, canonical_json(manifest).decode())
        )
        self._db.execute(
            "INSERT INTO versions VALUES (?, ?, ?, ?, ?, ?)",
            (ruling_id, version, author, canonical_json(content).decode(), subject_id, self._now()),
        )
        return subject_id

    def _require(self, kind, from_state, to_state):
        if (from_state, to_state) not in COMMAND_EDGES[kind]:
            raise Refused("illegal_transition", f"{kind} cannot move {from_state} -> {to_state}")
        try:
            self.lifecycle.require(from_state, to_state)
        except lifecycle_module.IllegalTransition as exc:
            raise Refused("illegal_transition", str(exc)) from None

    def _move(self, ruling, to_state, kind, who, reason):
        self._require(kind, ruling.state, to_state)
        self._db.execute(
            "INSERT INTO transitions (ruling_id, from_state, to_state, kind, actor, reason, "
            "subject_id, at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (ruling.id, ruling.state, to_state, kind, who.person, reason,
             ruling.subject_id, self._now()),
        )

    def _signing(self, ruling_id, subject_id, actor, request_id):
        ruling = self.get(ruling_id)
        who = self._resolve(actor, ruling.profile)
        if not isinstance(request_id, str) or not request_id:
            raise Refused("request_id", "a request id is required")
        if self._db.execute(
            "SELECT 1 FROM signatures WHERE request_id = ?", (request_id,)
        ).fetchone():
            raise Refused("replayed_request", "this approval request was already used")
        if subject_id != ruling.subject_id:
            raise StaleSubject("the subject changed since it was viewed; review it again")
        return ruling, who

    def _sign(self, ruling, who, request_id, capacity, decision, reason):
        self._db.execute(
            "INSERT INTO signatures (id, request_id, ruling_id, subject_id, epoch, signer, roles, "
            "capacity, decision, reason, at, authentication) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (new_id("sig"), request_id, ruling.id, ruling.subject_id, ruling.epoch, who.person,
             json.dumps(sorted(who.roles)), capacity, decision, reason, self._now(), self._signed_in(who)),
        )

    def _as_validator(self, ruling, who):
        if ruling.state != "proposed":
            raise Refused("illegal_decision", f"validators act on proposed rulings, not {ruling.state}")
        if not who.has(*EXPERTS):
            raise Refused("role", "only experts in this profile validate")
        if who.person == ruling.author:
            raise Refused("self_validation", "the author cannot validate their own ruling")

    def _as_lead(self, ruling, who):
        if not who.has("expert_lead"):
            raise Refused("role", "only the expert lead settles disputes")

    def _validator_of(self, ruling) -> str | None:
        for s in reversed(ruling.signatures):
            if s.decision == "approve" and s.capacity in ("validator", "lead") \
                    and s.subject_id == ruling.subject_id:
                return s.signer
        return None

    def _ends_last_round(self, ruling) -> bool:
        """Would one more disagreement, counted with the earlier ones, use up the rounds?"""
        earlier = 0
        for t in reversed(ruling.history):
            if t.kind in _AGREEMENTS:
                break
            earlier += t.kind in _ROUND_ENDS
        return earlier + 1 >= ROUND_LIMIT

    def _gate(self, gate, ruling):
        result = self._gates.evaluate(gate, self._manifest(ruling), self)
        if not result.passed:
            raise Refused("gate", f"{gate} gate {result.decision}: " + "; ".join(result.reasons))

    @staticmethod
    def _need_reason(reason):
        if not isinstance(reason, str) or not reason.strip():
            raise Refused("reason", "a reason is required")
