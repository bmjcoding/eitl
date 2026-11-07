# Sessions and the session assistant

A session is anchored to one case, field, run and expert: a `sessions` row and insert-only `turns`
in the register, request and response over that store, not a workflow. The `sessions.py` and
`assistant.py` docstrings state the pure pieces and the assistant's loop.

## Commands

| Command | Contract |
|---|---|
| `open_session(profile, case, field, run=...)` (EITL-01, 02) | Refused, writing nothing, for no case, a case the profile's plugin doesn't hold, a field the profile doesn't grade, a redacted view missing a declared scope dimension, or a person who isn't an expert in the profile. The candidate base (main, the open release candidate and validated changes that stack on it; with no source control, the plugin's tree) and turn 1, the start trace (the redacted view, this expert's verdicts on the case in that run, and the approved rulings whose scope covers it), are derived, never supplied. |
| `record_verdict(..., run=...)` | The host review tool's `right` or `wrong` on one field of one case in one run. Unsigned. A session loads only its run's verdicts. |
| One expert (EITL-04) | Only the expert who opened a session acts in it; any expert in the profile may read it. |
| Turns (EITL-05) | Messages, tool calls, triage, restatements, confirmations and draft patches, in order, each a command with a receipt (the assistant's keyed by the turn number), at most `MAX_TURN_BYTES` (256 KiB). The workspace is rebuilt on every request from the base's artifacts and the stored draft. |
| `classify(verdict, cause)` (EITL-06, 07) | Words from the profile's `[triage]` vocabulary. Every routing rule is evaluated and identical routes coalesce. One route resolves; none or several is `clarification_required` and creates nothing until the expert reclassifies or picks a candidate (`resolve_route`). Registering a profile writes its `triage_routes`; every open and registration recomputes them and refuses any difference, and a trigger refuses stored triage that disagrees. |
| Restate and `confirm(restatement=n)` (EITL-08) | A restatement is one line, at most `MAX_STATEMENT` (500) characters, ending in `.`, `?` or `!`. The yes is to exactly the latest restatement, after the triage in force. A draft patch comes only after that yes, while it is current, only of the confirmed route's kinds, inside the allowlist, at most `MAX_PATCH_BYTES` (64 KiB). A new triage or restatement supersedes the yes and every draft after it (`superseded` turn). |
| `create`, `edit`, `revise`, `draft_ruling` | Every version stands on its author's current confirmation in their own session on the triggering case, of exactly its statement and triage, with at least one patch of an allowed kind. Checked in code and by trigger. |
| `review_conflicts` (EITL-09) | Every approved ruling of the profile whose scope overlaps the draft's, validated and unshipped included, is a possible conflict, named with state, statement, scope and changed files; the behaviour-defining artifacts at the pinned base are listed with digests. Proposing needs the current review; findings never block. |
| `grant_full_case(session)` (EITL-03) | A grant bound to the session's expert and case, at most once per request through the ledger. The token goes to the expert's screen only, never the register, transcript or assistant. |

## The session assistant

`Assistant(provider, model).reply(register, session)` is a short tool-using loop through
`ModelProvider`. Its tools (`read_file`, `search`, `edit_file`, `get_case_view`,
`list_rulings_in_scope`) are pure functions in `sessions.py` over a snapshot of plain data taking
only text arguments; no tool holds a plugin, executor, file system or socket. It restates and waits
for the yes before it edits; `edit_file` returns a draft against the base file's digest, and storing
it is a register command. What the model says, a "yes" included, is text.

| Bound | Value |
|---|---|
| Steps per reply | at most 8 (`max_steps`) |
| Tool calls per reply | `MAX_CALLS` = 12 |
| Recorded turns per reply | `MAX_REPLY_BYTES` = 256 KiB (the final bounded turn may cross it) |
| Deadline | `DEADLINE` = 60 s, checked before each model request |
| Model request | `MAX_CONTEXT_BYTES` = 128 KiB, always carrying the start trace, the latest triage, restatement and confirmation and the expert's latest message; omitted turns are recorded in a `context` turn, and if the pinned part can't fit no model is asked |
| Reads | `PAGE_LINES` = 200 lines at a time, lines cut at `MAX_LINE` = 300 characters |
| Search | stops at `MAX_MATCHES` = 50 without splitting files |
| Answers | cut at `MAX_ANSWER` = 4,000 characters |
| Tool input / output | over `MAX_INPUT` = 140 KiB isn't run; over `MAX_OUTPUT` = 64 KiB is replaced by an error; errors never echo a whole argument |

`Assistant.reply_steps` is the web service's seam: context, tools and transcript writes run on the
register owner, and only the model request leaves it ([web](web.md#bounded-work)).
