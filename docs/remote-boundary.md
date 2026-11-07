# Remote service boundary

The platform imports `eitl.remote`, `eitl.service_client` and optionally `eitl.proxy_model`; the
operator imports `eitl.operator`. The platform factory never constructs the target plugin,
executor, source repository or operator resource. Identities, signing policy and private approval
seals stay required by the register factory; remote access changes none of those checks.

## Platform connection

`ServiceClient(*, origin, dial_address, ca_file, capability_file, service, operations,
timeout_s=30.0, max_bytes=1 MiB, concurrency=4)` takes an exact HTTPS origin with no trailing slash,
its numeric dial address (no resolver; update it when the proxy Service address changes), and a
trusted `Operation(method, path)` table. It takes no URL from cases, discovery, tools or models.

- The capability is re-read on every call: schema `run.blacksand.service-capability/1`, the
  configured service, a positive safe-integer epoch, an expiry in integer milliseconds at most 900 s
  away, and a 43-character base64url token. Only it enters `Authorization`; the client holds no
  upstream key, and no file content or body enters an exception or repr.
- Each call has one monotonic deadline (`timeout_s`, at most 120 s) covering connect, TLS, writing,
  headers and body. Bodies are at most 1 MiB; headers, chunk framing, JSON depth and nodes are
  bounded. `cancelled=threading.Event()` interrupts waits within 100 ms; admission is immediate and
  bounded (`concurrency`, 1 to 32). No redirects, compression, environment proxies or retries.
- `RemotePlugin(client, contract, actor="bot")` implements every plugin operation and the revision,
  tree and receipt extensions. `RemoteRepo(client, repository)` passes object ids and metadata, never
  target or answer-key blob contents; it uploads only a closed golden membership document. Use
  `GitShipping` and `RemoteGitRef(remote_repo, register.ledger)`, never `GitRef`, with it.
- Object ids carry path-bound authority at the operator: a tree may use a blob only at a path where
  it is already authorized. Configured refs and their history (at most 1,024 commits on first setup)
  seed the bindings once; plugin exports, membership uploads and authorized undo results extend
  them. Keep this provenance with the operator queue database.

## JSON and authorization

The envelope is `run.blacksand.eitl.remote/1`: a fixed path per operation and a flat, closed request
of `schema`, `actor`, `request_id` (a correlation hash of version, operation, actor and arguments)
and the declared arguments. Responses repeat schema, operation and request id plus exactly `result`
or a fixed refusal `code`. Unknown fields, duplicate members, non-finite numbers and wrong types
refuse. The per-target `Contract` (reference: `refunds.service.contract()`) defines case fields,
grades, artifact and patch paths and execution provenance; only `get_full_case` returns sensitive
fields.

The operator resource verifies a signed resource JWT before touching a plugin: configured
RS256/ES256 keys, algorithm and `kid`, `typ=at+jwt`, exact issuer, a single audience and service
subject, finite `iat` and `exp` (lifetime at most 900 s), optional `nbf`, and the required scopes.
ID tokens and nonce-bearing tokens fail. Actor and case grants come from the resource configuration
and any narrower signed `actors`/`cases` claims; the plugin still enforces its own roles and grant
binding. Cookies and forwarded identity headers grant nothing. This is service-asserted actor trust,
not expert delegation; the trusted issuer rotates resource JWTs to the proxy, never the platform.

## Operator composition

A trusted factory returns `Resource(plugin_factory=..., contract=..., queue_path=...,
repository=..., repo=..., plugin_auth=..., source_auth=..., actors=..., case_grants=...,
source_actors=..., source_refs=..., max_jobs=1024)` (plus optional `coordinator_factory`,
`coordinator_auth` and `coordinator_actors`). `plugin_factory` opens a plugin on the calling thread
and alone knows the target, executor, receipts and kubeconfig; `source_refs` is the exact set of refs
the service may touch. `proxy_operations(contract, repository=..., source_refs=...)` emits the
`run.blacksand.service-proxy/1` tables: `/v1/<op>` and `/source/v1/<op>` upstream, reached by clients
at `/intranet/plugin/v1/<op>` and `/intranet/source/source/v1/<op>`.

```sh
python -B -m eitl.operator --factory deployment.operator:build \
  --host 0.0.0.0 --port 8444 --authority plugin.example.internal:8444 \
  --cert-file /operator/tls/cert.pem --key-file /operator/tls/key.pem
```

The factory is trusted startup code, never an HTTP field. The server admits four sockets by default,
one request per TLS connection, and ends transactions before Git, executor or receipt I/O.

| Limit | Value |
|---|---|
| Retained check, submission and ref-move keys | `max_jobs` = 1024 each (1 to 10,000); exhaustion fails closed; receipts aren't deleted |
| A new submission | 1,000 attempts and 10,000 grading rows, checked before any queue key or job |
| Readable operations | 10,000 attempts; no receipt or row is truncated |
| Wire pages | 128 rows, shrinking to fit 1 MiB; `cursor` in, `offset`, `total`, `next_cursor` out |
| Case grading history | 100,000 rows |
| Inline model usage | 16 records; larger arrays use a count/digest reference and `get_model_usage` |
| Synchronous check | polled within 2,350 s, inside the 40-minute activity and 45-minute schedule |

Paged results are assembled under one overall deadline; changed page metadata refuses. `check`
durably queues the key and request; `check_status` polls; `read_check` reads a committed receipt with
no executor I/O. A crashed running job becomes unknown and is never re-dispatched. There is no
runner, recovery, fixture, admin or generic execute API; remote plugins only poll `get_operation`.

## Lost calls

A lost call never proves it was unsent. A refused `submit_run`, `check` or `check_status` may follow
a lost success, so it becomes `unknown_result`; `PluginSubmit` keeps the original effect and its
child intents, and later reads resolve positive receipts under the same key. Cancelling an operation
makes all its attempts ineligible for approval. Ref moves stay at most once plus unknown: the operator binds
the key and request and holds the repository `flock` across the move, repeats read the original
reflog, and `RemoteGitRef` accepts positive read-back only, so absence stays unknown.

## RP and model composition

A web provider's `proxy` table has `origin`, `dial_address`, `ca_file`, `capability_file`,
`service`, `authorization_endpoint`, `token_endpoint`, `jwks_uri`, `discovery_path`, `jwks_path` and
`exchange_path`, relative to the web TOML. `ProxyRPClient` routes discovery and JWKS to exact GET
bindings and checks metadata endpoints against the mapping. The POST exchange sends only `{code,
code_verifier}`; client id, redirect, grant and `client_secret_basic` stay proxy-side, and only
`{id_token}` returns, checked locally.

`ResponsesProvider(client, models={...})` needs the binding `model.responses = Operation("POST",
"/openai/v1/responses")` and an explicit model allowlist. It sends bounded stateless messages,
instructions, local function definitions and a token bound, with `store` and `stream` false; returns
text and local function requests without running them; refuses provider tools; and records the
returned model, the HTTPS proxy route, measured latency and returned usage (`None` when absent).
