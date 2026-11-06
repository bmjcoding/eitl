# Web work and provider logout

The web module has one register/SQLite/auth owner. `web.work.prepare` evaluates
only read preparation or rollback-only register previews. Missing transport
observations become immutable `io_work.Call` work (JSON operands and a transport,
never a register, connection or browser session). The finite I/O pool executes
that work. The owner revalidates the live session by key, principal/person/groups,
intent and attestation identity, request identity and append-only register revision
before accepting it. Commit invokes the handler/command once using its exact
observations; an unexpected network operation fails closed. Signed commands also
repeat their prepared-observation and intent/turn checks under `BEGIN IMMEDIATE`,
before any attestation is consumed or decision is written. Preparation may
reevaluate a preview to discover its next dependency; it never consumes an
attestation, claims a grant, moves a source ref or dispatches target execution.
Content-addressed source composition/materialisation remains backed by the
already approved objects. No SQLite transaction or acting context spans a wait.

`Assistant.reply_steps` is the model-call seam: context, tools and transcript
writes run on the owner; only the model request is detached. The synchronous
`reply` reference interface remains available; the production Responses adapter's
`complete_bounded` interface consumes its remaining allowance without adding
transport/thread imports to the assistant's pure tool loop. Actual Responses, RP, plugin and
source adapters consume the outer remaining deadline and cancellation through
`ServiceClient`. Existing per-collection paging deadlines narrow that allowance
and survive preparation reevaluation. A conservative register revision check can
return 409 when an unrelated register writer commits during preparation.

Defaults:

- 64 admitted ordinary requests, including body reception; excess gets 503
  before receiving a body. Logout has 8 separate admissions and one reserved
  I/O worker. The ordinary pool has four workers and immediate excess refusal;
  no unbounded executor queue is used for detached I/O.
- Five seconds total for a body, 60 seconds total per request (monotonic),
  256 KiB body, 100 headers / 16 KiB combined, 16 KiB query, 4 KiB path,
  200 form/query fields. Web responses have an 8 MiB ceiling.
- 128 preparation calls and 8 MiB retained observations. A transport call allows
  at most 1 MiB JSON, 16 KiB response headers, 8 KiB lines, bounded JSON depth
  and nodes. ServiceClient's own configured timeout can only shorten a call.
  RP defaults to ten seconds; plugin/model defaults remain configured by their
  clients. Cached key verification needs no I/O slot. Concurrent JWKS reads
  share one work item; failed refreshes are throttled for 60 seconds. Key TTL
  remains one hour, refresh interval one minute; expired keys are never used.
- Assistant defaults remain eight steps, twelve tool calls, 60 seconds,
  128 KiB model context and the existing 256 KiB reply stop policy, with the
  existing individual tool/text limits. The stop policy permits its final
  bounded turn to cross the aggregate threshold.
- Socket cancellation is checked at most every 100 ms. ASGI disconnect and
  shutdown cancel detached work and discard late results; no late exception
  text is logged. Uvicorn has a five-second graceful shutdown allowance.
  The idle owner executor remains available for idempotent embedded cleanup;
  its SQLite connections are closed and cannot be reopened after shutdown.

Local synchronous reference plugins stay on the owner, including ones with their
own SQLite store. Custom embedded synchronous assistants/adapters must be trusted
local finite work. The production network interfaces above use detached work;
an arbitrary blocking custom Python function is not made cancellable by this
module. Direct embedded OIDC transport additionally requires configured numeric
dial addresses (or a numeric URL); deployed CLI mode still requires ProxyRPClient.

## OP registration

Register one HTTPS back-channel URI per configured provider:
`https://<public-origin>/auth/backchannel/<provider-name>`. The handler accepts
POST `application/x-www-form-urlencoded`, field `logout_token`; unknown form
fields are ignored. It uses neither cookies, Origin nor CSRF for authorization.
All browser POSTs retain their existing Origin/session/CSRF requirements.
`/api/auth/backchannel/<provider-name>` is an equivalent JSON-client route.

Configure the existing exact issuer/client audience and RS256/ES256 verification
keys through discovery and the fixed proxy mappings. The logout profile requires
finite iat and exp, an age/lifetime of at most 300 seconds with 30 seconds clock
leeway, a nonempty jti of at most 256 characters, the exact empty
`http://schemas.openid.net/event/backchannel-logout` event, and sub and/or sid.
Nonce, access-token/authentication claims and other explicit token types are
refused. `logout+jwt` is preferred; absent typ / JWT remain supported for OP
compatibility. ID tokens reject logout events and logout/access token types.

Set `backchannel_logout_session_required=false` when registering: both subject-
and session-based logout are supported. Enable OP `sid` issuance to identify
individual OP sessions. Login and every verified step-up must consistently carry
the same sid (or consistently omit it). Both sub and sid must match together;
sub-only affects that provider/issuer principal, independently of canonical
person aliases at other providers.

Valid logout first reserves replay memory durably, then ends matching browser
sessions, flows, intents, attestations and completion tickets. A bounded
provider-scoped cutoff also rejects a matching sign-in started before the event
whose sub/sid is learned only after exchange. New flows remain possible. A
replayed jti succeeds without touching any new session. Already ended events
succeed; invalid events return 400 without changing session/auth state. Account
logout does not undo previously authorized durable effects. A lost grant response
keeps its original claim as unknown, without reissuing it under another key.

Keep `<register-file>.web-logout.sqlite3` on the same persistent protected volume
as the register. This small SQLite file, used only by the database owner, stores provider/issuer,
SHA-256 jti fingerprints and expiry, never tokens/sub/sid/credentials. Keep it
through restarts and backup/restore within the valid-token window. Memory-backed
registers use memory-only replay storage. Replay capacity is 4,096 until exp plus
leeway; pre-event flow cutoffs are separately capped at 4,096 for 660 seconds.
Capacity/storage errors fail closed before applying an event. This composition
requires one web replica/owner; distributed sessions are outside this interface.

Deployment must supply public TLS/DNS/ingress reachability from the OP, the existing RP
registration/redirect/PKCE/step-up mappings, proxy capability/CA/numeric address,
resource grants, seal keys and persistence. These tests use generated local OP,
model and plugin fixtures; they do not establish a live enterprise integration,
CAEP/SSF/delegation, deployment, or whole-service Kubernetes lockdown.

## Command forms

Confirmed sessions offer only their matching tolerance, engineering ticket or
answer-key correction command, bound to session/confirmation/turn. Correction
validation and engineering sign-off queues carry exact displayed ids, one moved
case per intent. Comparison details link one reviewer record or revision
manifest for adjudication/signing. Every path uses begin-signature, fresh step-up,
final confirmation and the existing transactional approval seal rules. No generic
command console, unsigned/batch revision path or new governance is introduced.
