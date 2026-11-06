# Remote service boundary

The platform imports `eitl.remote`, `eitl.service_client`, and optionally
`eitl.proxy_model`. The operator imports `eitl.operator`. The platform factory
must never construct the target plugin, executor, source repository, or operator
resource. Identities, signing policy, and private approval seals remain required
by the real register factory; remote access changes none of those checks.

## Platform connection

`ServiceClient` takes one exact HTTPS **origin without a trailing slash**, its
numeric `dial_address`, public `ca_file`, operator-delivered `capability_file`,
expected `service`, and a trusted dictionary of `Operation(method, path)` values.
It accepts no URL from cases, discovery, tools, model responses, or request input.
TLS verifies the origin's hostname; the numeric address avoids an unbounded DNS
resolver. A deployment must update the numeric address through trusted connection
configuration when its proxy Service address changes.

The capability is re-read on every call. Its exact schema is
`run.blacksand.service-capability/1`, with the configured service, positive safe
integer epoch, future millisecond integer expiry at most 900 seconds away, and a
43-character base64url token. Only this proxy capability enters Authorization.
The client owns no upstream plugin/source/model/OIDC key. File contents and HTTP
bodies never enter an exception message or object repr.

Each call has one finite monotonic deadline (default 30, maximum 120 seconds),
covering connect, TLS handshake, request writing, headers and body, including
trickles. Requests/responses are at most 1 MiB; headers, chunk framing, JSON depth
and node counts are bounded too. Optional `cancelled=threading.Event()` interrupts
socket waits within 100 ms. Admission is immediate and bounded (default four).
The implementation uses nonblocking sockets, closes them in `finally`, and starts
no call threads. Redirects, compression, ambiguous framing, environment proxies,
CONNECT, retries and direct fallback are absent.

`bindings(contract)` creates the fixed plugin and source operations.
`RemotePlugin(client, contract, actor="bot")` implements all eleven plugin
operations and the required revision/tree/receipt extensions. Explicit expert
case methods carry their supplied actor. Other operations use the factory's
configured actor. `RemoteRepo(client, repository)` passes object ids and file/blob
metadata; it never uploads a live Repo or reads target/answer-key blob contents.
Its only content upload is a parsed, closed golden membership document.
`GitShipping(remote_repo, remote_plugin_factory)` and
`RemoteGitRef(remote_repo, register.ledger)` use the existing governed shipping
logic. Do not use local `GitRef` for a remote repository.

Object ids carry path-bound authority at the operator. A tree may use a blob only
at a path where the operator has already authorized it. Reading object metadata
does not grant a new association. Initial trusted configured refs and their history
(at most 1,024 commits on first setup) seed these bindings once; plugin exports,
golden membership uploads and authorized undo results extend them at their exact
paths. Tree composition, commits, imports, undo inputs and ref moves enforce the
bindings. Preserve this provenance with the operator queue database. Cases and
answer-key blobs cannot become public prompt artifacts through object aliases.

## JSON and authorization

The envelope is `run.blacksand.eitl.remote/1`. Every operation has a fixed path
and a flat closed request containing `schema`, `actor`, `request_id`, and the
operation's declared arguments. `request_id` hashes the version, operation, actor
and arguments; it is correlation, never authentication or a new effect key.
Responses repeat schema, operation and request id plus exactly `result`, or a
fixed refusal `code`. Unknown fields, duplicate JSON members, non-finite numbers,
wrong types and unsupported operations refuse. The trusted per-target `Contract`
defines public/full case fields, grade vocabulary, artifact/patch paths and
execution provenance; `refunds.service.contract()` is the reference binding.
Only `get_full_case` permits the configured sensitive fields. Target context,
receipt internals, source/answer-key bytes and raw cases have no redacted schema.

The operator resource verifies an actual signed JWT before touching a plugin or
its store: configured RS256/ES256 public keys/algorithm/kid, `typ=at+jwt`, exact
issuer, single audience and service subject, finite required iat/exp (maximum
900-second lifetime), optional nbf, and required scopes. ID tokens/nonce-bearing
tokens fail resource authentication. Actor and case grants are enforced by the
resource configuration and any narrower signed `actors`/`cases` claims. The
plugin independently enforces its profile identity/role and expert/case token
binding. Cookies and forwarded identity headers grant nothing.

This is **service-asserted actor trust**. It is not expert delegation, an RFC 8693
broker, CAEP, DPoP or Kerberos. The trusted issuer/operator must deliver and rotate
resource JWTs to the proxy; the platform never mints or holds them.

## Operator composition and recovery

A trusted factory returns `Resource(plugin_factory=..., contract=...,
queue_path=..., repository=..., repo=..., plugin_auth=..., source_auth=...,
actors=..., case_grants=..., source_actors=..., source_refs=...)`. `plugin_factory`
opens a new target plugin/SQLite connection on the current thread. Only this
factory knows the target module/root/store, BlacksandExecutor, receipt root and
Kubernetes configuration. The source `Repo` is one configured local bare repo.
`source_refs` is the **exact** set of main/release/PR refs this service may touch;
another repository or ref fails at the receiver too.

`proxy_operations(contract, repository=..., source_refs=...)` emits the closed
operation tables for the accepted Blacksand `run.blacksand.service-proxy/1`
configuration. Plugin paths are `/v1/<operation>` and source paths
`/source/v1/<operation>`. The corresponding client paths are
`/intranet/plugin/v1/<operation>` and
`/intranet/source/source/v1/<operation>`. Endpoint names can be configured in
both table generation and client bindings. Source/import/export bodies constrain
the repository; source ref fields constrain the exact configured refs.

Run the operator with the locked web cryptography dependency available:

```sh
python -B -m eitl.operator --factory deployment.operator:build \
  --host 0.0.0.0 --port 8444 --authority plugin.example.internal:8444 \
  --cert-file /operator/tls/cert.pem --key-file /operator/tls/key.pem
```

The factory specification is trusted startup code, never an HTTP field. The
server has four admitted request sockets/threads by default, a finite backlog
and socket-owner watchdog, and one request per TLS connection. It does not
share live SQLite connections between threads. Check, attempt and bounded receipt
recovery workers each open their own plugin connections. Transactions end before
Git, executor or receipt I/O. The queue admits at most 1024 retained check,
submission and ref-move keys each by default, with no automatic receipt deletion.
Exhaustion fails closed and requires operator retention/capacity handling.

New submissions admit at most 1,000 total attempts and 10,000 grading rows, before
creating a queue key or target job. Status and grading use bounded wire pages: optional integer
`cursor`, and response `offset`, `total`, `next_cursor` plus the selected rows.
Case grading history uses the same paging protocol, with a 100,000-row collection
ceiling. Pages contain at most 128 rows and shrink further to fit the 1 MiB body bound.
Cancellation returns an id/status acknowledgement before the client reads status.
The adapter assembles the original Plugin result shape under one overall read
deadline, never a fresh deadline per page. Changed page metadata refuses the read.
Previously admitted reference jobs up to 10,000 attempts remain readable and
cancellable; no receipts or rows are silently truncated.

Small model-usage arrays stay inline; larger arrays use a count/digest reference
and the fixed `get_model_usage` operation. That operation authorizes the original
operation, actor, case and repeat and pages the records independently. Sixteen is
an inline threshold, not an acceptance limit. The adapter checks identity, count,
digest, page continuity and the shared collection deadline, then restores every
usage record to the logical attempt. Stored receipts are not rewritten.

`check` durably queues the original key and immutable request, then returns.
`check_status` only polls that job; `read_check` only reads a committed receipt
with zero executor I/O. The synchronous adapter polls within a 2350-second total
check bound, so a 2222-second admitted check fits the existing 40-minute activity
and 45-minute schedule. No proxy call exceeds 120 seconds. A crashed running job
becomes unknown and is never re-dispatched; the bounded recovery worker reads
original-key receipts, honoring their persisted backoff. Queued jobs and pending
attempts survive restart. Missing receipts never authorize execution. There is no
runner, recovery, fixture, admin, generic execute or arbitrary-module HTTP API.
`evaluation.drive` uses a local instance capability only for reference execution;
remote plugins expose no driver and only poll `get_operation`.

A lost call never proves it was unsent. In particular, a remote submission refusal
can follow an earlier lost success or changed authorization. It therefore becomes
`unknown_result`; `PluginSubmit` preserves the original started/unknown effect
and child intents instead of calling `settle_unsent`. Reads can later resolve
positive receipts under the same key. Cancellation conservatively makes every
attempt in that operation ineligible for approval.

The same conservative rule applies to check submission/status refusals, including
later authorization or validation changes. A closed diagnostic code may explain
the refusal; it does not prove that the original keyed check never ran. Restored
authority can read its positive receipt without another dispatch.

Ref moves keep their original **at-most-once plus unknown** guarantee. The
operator durably binds the key/request and holds the local repository flock,
inherited by Git, across the actual move. Repeats read the original reflog and
never dispatch again after a claimed ambiguous move. The platform has no flock
that can fence this sender. `RemoteGitRef` accepts positive read-back, and offers
no remote negative proof: absence remains loudly unknown. Hosted Git/PR services
need their own adapter and grant/receipt semantics at this seam.

## RP and model composition

A web provider may configure a `proxy` table instead of `client_secret_file`.
It contains `origin`, `dial_address`, `ca_file`, `capability_file`, `service`,
`authorization_endpoint`, `token_endpoint`, `jwks_uri`, `discovery_path`,
`jwks_path`, and `exchange_path`. These are public values/file references only.
Paths in files are relative to the web TOML file. The real web CLI requires
proxy providers; direct secret files remain explicit development/embedded-test
configuration. `ProxyRPClient` routes discovery/JWKS to exact GET bindings and
checks all metadata endpoints against the trusted mapping. Fixed POST exchange
sends only `{code,code_verifier}`; configured client id, redirect, token endpoint,
grant and client_secret_basic stay proxy-side. Only `{id_token}` returns. Existing
issuer/audience/signature/nonce, identity translation, level and intent checks
still run in the RP. There is no metadata-selected egress or token fallback.

`ResponsesProvider(client, models={...})` requires the fixed
`model.responses = Operation("POST", "/openai/v1/responses")` binding and an
explicit model allowlist. It sends bounded stateless messages, instructions,
local function definitions and a token bound, with store/stream false. EITL's
application tool transcript is encoded as application conversation data; no
provider call ids are invented. The adapter returns text and local function
requests without running them, rejects unsupported/provider tools, and records
the **returned** model, actual HTTPS proxy route, measured latency and returned
usage. Missing usage is `None`. See the
[official function calling guide](https://developers.openai.com/api/docs/guides/function-calling).

The synchronous seams are preserved. Global web prepare/I/O/commit ownership,
logout, remaining forms, full platform/Temporal mTLS deployment, persistence,
backup and whole-service network policy verification are subsequent work.
