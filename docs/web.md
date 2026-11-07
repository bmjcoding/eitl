# The web service

`eitl.web` (group `web`) serves pages and a JSON API over the register's commands and reads, and
decides nothing about rulings. The docstrings of `web/app.py`, `web/auth.py` (sessions, flows,
attestations), `web/oidc.py` (ID-token rules), `web/config.py` and `web/work.py` hold the details.

## Configuration

The service file (`web.toml`, at most 64 KiB) has `public_origin` (an HTTPS origin, no path),
`providers`, `people` (the people file) and optionally `seal_keys_file` and `development` (default
`false`). Each `providers.<name>` has `issuer`, `client_id`, `levels.<level>` (`acr` and/or `amr`
lists) and optionally `groups_claim` (default `groups`), `groups` (group name -> claim value),
`audiences`, and exactly one of `proxy` ([remote boundary](remote-boundary.md#rp-and-model-composition);
required outside development) or `client_secret_file` (private, at most 4 KiB). The people file
lists provisioned `[[principal]]` rows of `issuer`, `subject` and `person`. Unknown keys, an empty
level, a duplicate principal or an unknown issuer refuse.

Role groups and the signing level are in the governed profile (`access = {roles = {role =
[groups]}, sign_level}`, `sign_level` optional). Pages follow the profile's **current** version; a
signature uses the version its subject names (profile-wide commands use the latest). A principal
with no people row can view what its groups allow but can't write or sign.

## Requests

- `/x` renders a page and `/api/x` returns the same data as JSON. A profile's pages need a role.
- Every write is a POST that needs this service's `Origin`, a session and its CSRF token (form field
  `csrf` or `X-CSRF-Token`), and names what the person was shown: a subject id, proposal, golden
  change or membership, release manifest, or the session's latest turn. A write from an older view
  is refused as stale.
- Sessions: server-side, keyed by the SHA-256 of the `__Host-eitl` cookie (`Secure`, `HttpOnly`,
  `SameSite=Strict`), 8 hours from sign-in and 30 minutes idle at most. Sign-in flows use
  `__Host-eitl-flow` (`SameSite=Lax`), live 10 minutes, are used once, and are capped at 10,000.
- Every response carries `Content-Type`, `Content-Security-Policy: default-src 'self'; base-uri
  'none'; frame-ancestors 'none'; form-action 'self'`, `nosniff`, `no-referrer`, `no-store`,
  `X-Frame-Options: DENY`, same-origin COOP and CORP, and HSTS for one year. Pages have no script
  and no inline style; every value is escaped.
- Logs name the route and status only; uvicorn's access log and forwarded-header trust are off.

## Sign-in and step-up

Sign-in is OIDC authorization code with PKCE (S256) as a confidential client; ID tokens get 30 s
leeway, and keys are kept at most an hour and refetched at most once a minute. Provider HTTP is HTTPS
only, no redirects, 10 s timeout.

A signature (`sign`, `clear_tripwire`, `decide_invariant`, `review_release`,
`propose_golden_change`, `sign_golden_change`, `record_tolerance`, `file_engineering_ticket`,
`correct_answer_key`, `validate_correction`, `sign_off_move`, `adjudicate`, `sign_revision`) is
three steps: a POST naming the shown subject creates an intent with its own id and digest; the
person signs in again (`prompt=login`, `max_age=0`, the level's `acr_values`) as the same account,
in a flow bound to that intent; a final POST naming the intent runs the one command, which consumes
the attestation the verified sign-in became. Attestations expire 5 minutes after `auth_time`. The
audit kept per row is exactly `{id, session, iss, sub, auth_time, acr, amr, levels, translation,
level}`, never a token.

**Command forms.** A confirmed session offers only the tolerance, ticket or correction command its
route allows, bound to the session, confirmation and turn. Correction validation and engineering
sign-off queues carry the displayed ids, one moved case per intent. Comparison details link one
reviewer record or revision manifest for adjudication or signing. There is no generic command
console and no batch path. Queuing an engineering patch has no form.

## Bounded work

One owner thread holds SQLite, sessions and auth state. `web.work.prepare` evaluates read-only
preparation or rollback-only previews; missing transport observations become immutable
`io_work.Call` work run by a finite I/O pool. Before commit the owner revalidates the live session,
principal, intent, attestation, request and append-only register revision, then runs the command
once with exactly those observations; an unexpected network call fails closed. Signed commands
repeat their checks under `BEGIN IMMEDIATE` before consuming an attestation. Preparation never
consumes an attestation, claims a grant, moves a ref or dispatches execution, and no transaction
spans a wait. An unrelated register commit during preparation can return 409.

| Limit | Value |
|---|---|
| Admitted requests (including body reception) | 64 ordinary (excess 503 before the body); 8 for logout, with one reserved I/O worker |
| I/O workers | 4, excess refused at once |
| Body | 256 KiB, 5 s total; forms or JSON, no repeated field, at most 200 fields |
| Request | 60 s total; 100 headers and 16 KiB combined; 16 KiB query; 4 KiB path |
| Response | 8 MiB |
| Preparation | 128 calls; 8 MiB retained observations |
| Transport call | 1 MiB JSON, 16 KiB headers, 8 KiB lines, bounded JSON depth and nodes |
| Cancellation | checked at most every 100 ms; disconnect and shutdown discard late results |
| Shutdown | uvicorn graceful allowance 5 s |

Local reference plugins run on the owner. A custom synchronous assistant or adapter must be trusted
finite work, since a blocking function can't be cancelled; the deployed CLI requires `ProxyRPClient`.

## Back-channel logout

Register `https://<public-origin>/auth/backchannel/<provider-name>` (JSON twin under `/api`) with
`backchannel_logout_session_required=false`. It takes a form POST with `logout_token`, other fields
ignored, and uses no cookie, Origin or CSRF.

- The logout token needs the configured issuer and audience, RS256/ES256 keys, finite `iat` and
  `exp`, age and lifetime at most 300 s with 30 s leeway, a non-empty `jti` of at most 256
  characters, the empty `http://schemas.openid.net/event/backchannel-logout` event, and `sub` and/or
  `sid`. A nonce, access-token claims and other token types are refused; `typ` is `logout+jwt`,
  `JWT` or absent. ID tokens with logout events are refused.
- Login and every step-up carry the same `sid` or none; `sub` alone ends that provider principal's.
- A valid event reserves its replay entry durably, then ends matching sessions, flows, intents,
  attestations and completion tickets, and cuts off matching sign-ins that started before it. A
  replayed `jti` succeeds without touching new sessions; an invalid event returns 400 and changes
  nothing. Logout never undoes durable effects already authorized.
- Replay state is `<register-file>.web-logout.sqlite3` (provider, issuer, SHA-256 `jti` fingerprints
  and expiry; never tokens, `sub` or `sid`), on the register's protected volume and kept through
  restarts and restores. Capacity: 4,096 replays until `exp` plus leeway, and 4,096 pre-event
  cutoffs for 660 s. Capacity or storage errors fail closed. A memory register uses memory-only
  replay state.
