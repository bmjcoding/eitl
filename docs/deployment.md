# Portable deployment

The deployed Interface is one reviewed `deployment.toml`, public web/people/contract
files, external private files and an initialized local SQLite volume. Run
`python -I -B -m eitl.runtime web --config /config/deployment.toml` and the same
command with `worker`. There is no default factory, development mode, dynamic
module name, local target, executor, source path or provider fallback. `check`
validates local composition without starting a listener. Manifests run the
lightweight `python -I -B -m eitl.health web|worker --config ...` finite exec
probes; there is no HTTP control/health API. Web checks its TLS owner response;
worker checks fresh polling/sweep observations bound to this process instance.

`Composition.register(identities, signing, seals)` keeps the sealed-approval factory contract.
Web supplies its own live identity adapter and single-use attestations. Worker
uses its explicit platform reader and current principal-to-person mapping for
verification; it cannot invent browser authentication or an expert. Both use
private external seal keys and the existing verification/gates. Every register
connection is constructed on its owner. The periodic sweep has one dedicated
SQLite owner; admission reserves/reads/closes a connection in one thread.

Background engineering ownership checks use the required public
`engineering_directory_file`: exactly `{"profile":"refunds","engineers":["eng"]}`.
It names canonical people already in the web people table. The operator maintains
this static directory as current engineering role facts; every lookup rereads the
file, so removing a person revokes background engineering ownership immediately.
An empty list disables that role. Missing/invalid files fail closed. This adapter
returns only the engineer role, never expert roles, authentication or signing
attestations. Browser requests continue to resolve their live authenticated groups.

## Supported adapters

* `source.backend = "remote-reference"`: the existing RemoteRepo, RemoteGitRef
  and GitShipping against one operator-configured local bare repository. This
  supports the declared source/revision/engineering protocol. It is not a hosted
  Git/PR integration. Other source backends refuse.
* `coordinator.backend = "remote-reference"`: the existing LocalCoordinator,
  owned by the operator resource. The closed authenticated active/receipt/deploy
  operations do not expose installation, worker reports or runtime admission.
  This switches reference coordinator state; it does not deploy a hosted app.
* `model.backend = "responses-proxy"`: ResponsesProvider with exactly the
  configured assistant/reviewer model IDs, actual returned usage and finite calls.
  Reviewer uses its configured prompt/version and existing qualification gate.
  No paid/live model result is established by the generated local listener tests.
* `temporal.topology = "dedicated-postgresql-1.32.1"`: dedicated Temporal 1.32.1
  with PostgreSQL, private frontend CA, namespace `eitl`, retention 30 days.
  Shared Temporal is refused. mTLS authenticates CA membership, not namespace
  authorization; every frontend CA certificate must belong to this dedicated
  installation. The explicit dedicated server `--allow-no-auth` option permits
  the stock server without an authorizer. It must never be used as shared tenancy.

The platform contains no plugin target modules/cases/answer keys, executor modules,
operator resource, kubectl, Git binary, runner socket, kubeconfig, RP client secret
or provider key. The trusted operator resource owns all of those authorities.
Its source/provenance, JWT signature/grants and replay-only receipts stay intact.
Proxy transport is server-authenticated TLS plus a rotating proxy capability;
it is not proxy mTLS or expert delegation.

## Configuration and paths

All file references are absolute or relative to the file naming them. Runtime
normalizes those references once; files must resolve to regular files without
write permission for group/other. Private files additionally forbid other access
and must belong to root or the process user. Kubernetes projected Secret symlinks
are supported. Web, people and seal specifications are read at most64KiB each;
raw seal keys and local RP secrets at most4KiB. Nested configuration is consumed
through the same bounded reader, validating the opened descriptor before reading
its bytes, without a later unchecked reread. Public ConfigMaps use 0444; private Secret files use 0440 with the
Pod's fsGroup. `/state/data` must be 0700 owned by UID/GID 10001, databases 0600.
The initializer and process entry points set umask 077.

The top-level fields are exactly: `schema`, `register`, `web_file`, `contract_file`,
`reader`, `engineering_directory_file`, `proxy`, `source`, `coordinator`, `model`, `temporal`, `tls`. Schema is
`run.blacksand.eitl.deployment/1`. Missing/unknown fields and unsupported backends
refuse. The checked examples in the opt-in native fixture generate every value;
no sample contains a secret or a development signer.

```toml
schema = "run.blacksand.eitl.deployment/1"
register = "/state/data/register.sqlite3"
web_file = "web.toml"
contract_file = "contract.json"
reader = "platform-reader"
engineering_directory_file = "engineers.json"
[proxy]
origin = "https://eitl-proxy.internal:8443"
dial_address = "192.0.2.10"
ca_file = "/keys/proxy-ca.pem"
capability_file = "/keys/capability.json"
service = "eitl"
[source]
backend = "remote-reference"
repository = "operator-configured-repository"
[coordinator]
backend = "remote-reference"
[model]
backend = "responses-proxy"
assistant = "operator-approved-assistant-model"
reviewer = "operator-approved-reviewer-model"
reviewer_prompt_file = "reviewer.txt"
reviewer_version = "1"
[temporal]
topology = "dedicated-postgresql-1.32.1"
address = "192.0.2.11:7233"
server_name = "eitl-temporal.internal"
namespace = "eitl"
ca_file = "/keys/temporal-ca.pem"
cert_file = "/keys/temporal-client.pem"
key_file = "/keys/temporal-client-key.pem"
[tls]
port = 8443
ca_file = "/keys/web-ca.pem"
cert_file = "/keys/web.pem"
key_file = "/keys/web-key.pem"
```

These documentation addresses/model names are inputs to replace, not verified
live destinations. Web provider `proxy` values must use that exact proxy origin,
numeric address, CA/capability/service. Fixed RP mappings and full field names are
in [remote-boundary.md](remote-boundary.md). The deployment refuses direct RP
secret transport. The contract is public data exported operator-side with
`eitl.runtime.config.contract_document(operator_contract)`; no target import is
installed in the platform. Models, prompt, profiles and translations are reviewed
configuration. Empty/unbounded reviewer prompts refuse.

A web TOML names a people file and a seal-key TOML. Seal-key TOML contains only
`active = "stable-key-id"` and `[keys] stable-key-id = "/keys/seal-key"`. The raw
key is at least 32 independently generated private bytes. Retain all verification
keys for every existing approval; never reuse an ID for different bytes. Rotate
by adding a new active ID, keeping previous keys, and recreating both processes.

## Initialize outside the production image

1. Provision the operator plugin/resource, target store, runner receipts and one
   source repository. Configure the actual ResourceAuthority, exact actors/cases,
   repository/refs and the optional **separate** coordinator authority/factory.
   `eitl.runtime.coordinator.proxy_operations()` supplies its fixed operation
   table; the resource only supports the configured profile. Keep all executor,
   source/target paths and upstream credentials operator-side.
2. Run `eitl.conformance.run(remote_plugin, operator_harness)` against the real
   binding. The harness injects synthetic fixtures only operator-side and waits
   for the resource queue; there is no fixture/execute RPC. Export the resulting
   dataclass JSON, `plugin.profile().document()` and the closed golden membership
   (`golden.FIELDS`). Do not hand-author a passing report. Conformance proves the
   exercised protocol/redaction paths, not model or domain accuracy.
3. Deliver private approval keys and reviewed web/people configuration. Then run
   this **operator checkout tool**, with locked web dependencies and `src` installed
   on the operator's import path:

   ```sh
   python -B deploy/initialize.py --directory /operator/new-platform-state \
     --web-file /operator/web.toml --profile-file /operator/profile.json \
     --report-file /operator/conformance.json --golden-file /operator/golden.json
   ```

   Completeness uses the thirteen actual phases of pinned conformance kit0.2,
   including source_ingestion, plant and cleanup. Full-case reads are exercised
   within plant; protocol operation names are not a substitute for the phase
   vocabulary. Typed report fields and all source-ingestion outcomes are required.
   An existing directory, incomplete report, wrong profile/protocol, development
   configuration or missing keys refuses. The output has zero approvals. Copy
   this quiesced initial state through an operator maintenance Pod into the PVC,
   preserving the register **and** `.web-logout.sqlite3` sibling, UID/GID 10001 and
   private modes. No migration or live-file copy is performed at startup.
4. Adopt that exact membership through three existing `Register.sign_founding`
   commands from distinct freshly authenticated people, including the expert lead.
   Use the same OIDC `Client.exchange` verification, governed `WebIdentities`,
   `Attestations.issue` with the exact `signing_intent("sign_founding", arguments)`,
   profile/version and authenticated acting context as other signatures. This is a
   trusted operator ceremony, not development signing or a seed file. The native
   fixture executes it against generated HTTPS OP credentials, including PKCE,
   nonce, real token signatures and private approval seals. It never marks a JSON
   report or an automation identity as an expert. Production requires actual
   issuer registration and the three people's sign-ins/consent before admission.
5. Run reviewer `qualify(composition.reviewer, expert_labelled_redacted_set)` using
   the selected finite adapter and retain its binding-specific qualification in
   the register. A missing/failing qualification withholds labels and blocks the
   affected gate. Synthetic listener labels establish wiring only.
6. Run `python -I -B -m eitl.runtime check --config ...`, then start web/worker.
   Startup performs bounded plugin/source/coordinator reads before the web owner
   exists. It never dispatches a target, moves a ref or initializes a ledger.

## Image and Kubernetes

`deploy/Dockerfile` pins Python and the uv build stage by OCI digest. Its wheel-only,
`--require-hashes --no-deps` install consumes `deploy/requirements.txt`, exported
from `uv.lock` for web + temporal. Core dependencies remain empty. `.dockerignore`
excludes target/tests/operator/executor files even from intermediate image layers.
No credentials/configuration are copied into the image; uv/pip/build tools are not
installed into the final runtime.

```sh
uv export --locked --no-default-groups --group web --group temporal --no-dev \
  -o deploy/requirements.txt
docker build --platform linux/arm64 --provenance=false -f deploy/Dockerfile \
  -t eitl-local:built .
docker save eitl-local:built -o /operator/eitl-image.tar
```

No external publishing is necessary for the local proof. Verify the resulting OCI
manifest digest and imported runtime image ID, then supply the exact
`registry/name@sha256:...` to `deploy/kubernetes/render.py`. The renderer validates
digest syntax, refuses tags/placeholders and emits no assertion that a caller's
arbitrary digest was independently verified. The build/runtime evidence is that
verification. Re-export requirements and compare them before every build; do not
resolve new dependencies silently.

Render with public JSON facts: schema `run.blacksand.eitl.kubernetes/1`, `name`,
`namespace`, verified `image`, `storage_class`, finite `storage_size`, external
`config_map`, external `keys_secret`, exact HTTPS `public_origin` (443), fixed
`https_port`, `ingress`, `proxy`, `temporal`, `resolver`, `enforcement`. Each peer
has one exact namespace, nonempty Pod labels and one port in the same peer.
Ingress additionally names controller class, public certificate Secret and
upstream CA Secret. Use `resolver: null` for the numeric-address runtime; no DNS
exception is then emitted. A resolver, if actually required by the selected
configuration, must be the exact namespace/Pod peer on UDP/TCP 53.

```sh
python -I -B deploy/kubernetes/render.py /operator/install.json > /operator/objects.json
kubectl apply -f /operator/objects.json
kubectl rollout status -n eitl deployment/eitl --timeout=150s
```

One replica, Recreate, one Pod, two containers from the same image, one durable
local-semantics PVC. Restricted Pod Security; dedicated service account, no RBAC
or token; UID/GID 10001; read-only root; no privilege escalation; dropped ALL
capabilities; RuntimeDefault seccomp; finite CPU/memory/ephemeral resources and
separate bounded scratch. No sandbox RuntimeClass, host namespaces, hostPath,
privileged helper or runner socket. StorageClass names do not prove encryption.

The internal Service is HTTPS 443 to uvicorn TLS. The Ingress integration describes
NGINX TLS termination and CA/hostname-verified HTTPS to uvicorn: provision the
public certificate Secret and upstream `ca.crt` Secret, use the exact origin/SAN,
and install a compatible trusted controller with its configured namespace/labels.
The Ingress explicitly sets `nginx.ingress.kubernetes.io/enable-access-log: "false"`;
the controller's default request-line logging is not inherited for OIDC callbacks.
Uvicorn access logs and forwarded-header trust are also off. Verify the installed
controller's effective logging, including failure paths, before production admission.
The local fixture reaches
this same exact HTTPS origin through the selected browser/callback peer; a real
public ingress/controller and OP reachability remain live installation checks.

The worker starts only after a real SDK mTLS connection and startup sweep.
Readiness is renewed only after namespace/retention and its unique worker's
actual task-queue polling are observed, with a recent successful supervised sweep.
It is not a TCP/PID check. Health records bind process start time, so a container
restart cannot inherit readiness. Failed safety supervision stops the worker.
Startup, exec probes, call timeouts and shutdown are finite; Kubernetes provides
35 seconds termination grace, with worker SDK grace 10 and web grace 5. A forced
loss leaves original intents/keys for reconciliation, never a fresh generation.

## Dedicated Temporal / PostgreSQL installation

`deploy/temporal/render.py` pins stock server/admin-tools 1.32.1 and PostgreSQL 17.6
by verified digest. Input facts are exact namespaces, same-peer application and
operator labels, StorageClass, fixed PostgreSQL/frontend Service IPs, frontend TLS
name and external Secret name. Server and DB run separately from EITL's Pod.
There is no UI or HTTP frontend listener. Internal server roles bind loopback;
only 7233 is exposed. PostgreSQL accepts certificate-authenticated TLS as user
`temporal`; its certificate CN must match. There is no DB password in configuration,
argv or environment. Issue its server certificate for `eitl-postgres` **and the
fixed PostgreSQL Service IP**: the pinned postgres12 driver verifies the numeric
connection host even when a TLS server-name override is supplied.

Generate/deliver separate frontend and database CAs; leaf keys are external private
files. The server Secret contains `frontend-ca.pem`, `frontend.pem`,
`frontend-key.pem`, `system-client.pem`, `system-client-key.pem`, `db-ca.pem`,
`db-server.pem`, `db-server-key.pem`, `db-client.pem`, `db-client-key.pem`. The
application gets only its frontend CA/client pair, not DB/server/system keys. Use
proper SAN, basic constraints, key usage, SKI/AKI and client/server EKU. Real CA
issuance/renewal is an operator prerequisite; generated short-lived lab keys prove
mechanisms, not organizational issuance.

Apply namespace/account/config/PVC/policies and PostgreSQL first. Wait for the real
DB, then apply the emitted `temporal-schema` Job. It runs the pinned
`temporal-sql-tool` create/setup/update commands separately for `temporal` and
`temporal_visibility`, using the image's `/etc/temporal/schema/postgresql/v12/`
versioned schemas and certificate files. **Do not rerun creation over deployed
state or silently migrate it.** Retain completed Job logs and only then start the
frontend Deployment. The native probe exercises these actual images and schemas.

Register `eitl` through an authenticated SDK operator connection:

```python
from datetime import timedelta
from temporalio.api.workflowservice.v1 import RegisterNamespaceRequest
await client.workflow_service.register_namespace(RegisterNamespaceRequest(
    namespace="eitl", workflow_execution_retention_period=timedelta(days=30)),
    timeout=timedelta(seconds=5))
```

Verify DescribeNamespace retention and real worker/workflow progress. From the
same allowed source, first prove TCP/listener reachability and a valid mTLS RPC;
then require no-client-cert, independently wrong-client-cert, wrong-CA and wrong-
hostname to fail. A blocked network path is not a certificate negative control.
The lab uses a dedicated frontend CA; it makes no shared-namespace authorization
claim. A shared server needs a real ClaimMapper/Authorizer and an unauthorized-
principal test before a different supported topology can be implemented.

TLS fields were checked against [Temporal 1.32.1 configuration source](https://github.com/temporalio/temporal/blob/v1.32.1/common/config/config.go)
and [database TLS source](https://github.com/temporalio/temporal/blob/v1.32.1/common/auth/tls.go).
Certificate authentication follows [PostgreSQL 17](https://www.postgresql.org/docs/17/auth-cert.html).
[Temporal security](https://docs.temporal.io/self-hosted-guide/security) distinguishes
transport authentication from its optional authorizer.

## Network enforcement

Portable policies default-deny both directions. Egress selects only the exact
admin proxy and dedicated Temporal frontend; there is no direct IdP, plugin,
source, model, public, metadata, Kubernetes or node exception. Namespace and Pod
selectors are combined in each peer. Proxy packaging is the real Blacksand
`serviceObjects`, its grants, supervisor and durable audit lifecycle. Its client
peer combines the EITL namespace and labels. The small reusable packaging change
uses a bounded in-Pod listener readiness probe so CNI host lockdown need not admit
node-origin probe traffic. Run-mode floor/security/parser behavior is unchanged.

Standard [NetworkPolicy](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
requires an enforcing CNI and does not establish arbitrary node/startup isolation.
The tested local profile uses Cilium 1.18.3, `policyEnforcementMode=always`,
`extraConfig.allow-localhost=policy` and explicit host/remote-node/world deny for
EITL. Health/cluster infrastructure and the unrestricted control have separate
operator-owned policies; these do not select EITL. See [enforcement modes](https://docs.cilium.io/en/stable/security/policy/intro/)
and [node/host entities](https://github.com/cilium/cilium/blob/v1.18.3/Documentation/security/policy/layer3.rst).
The original gVisor sandbox floor stays in a separate unchanged cluster/profile.

For an existing authorized EKS installation, prepare these checks before admission:

```sh
kubectl -n kube-system get daemonset aws-node -o json
kubectl -n kube-system set env daemonset/aws-node NETWORK_POLICY_ENFORCING_MODE=strict
kubectl -n kube-system rollout status daemonset/aws-node --timeout=180s
kubectl get networkpolicy -n eitl -o json
kubectl get nodes -o json
```

The account operator must also enable `enableNetworkPolicy=true` on the installed
VPC CNI add-on, verify its actual supported version/kernel/address family and any
additional node/link-local enforcement, and run the same listening positive,
Service-NAT, fresh-start, node/API/metadata and IPv4/IPv6 probes on a Deployment.
Selecting `eks-strict` in the renderer emits portable policies, not a claim that
this cluster-wide enforcement already exists. The local Cilium result does not
prove EKS strict-mode/address-family behavior. [AWS startup enforcement guidance](https://docs.aws.amazon.com/eks/latest/userguide/cni-network-policy-configure.html)
is a live gate, not an instruction to create or spend on an account here.

## Consistent backup and recovery

Stop admission; quiesce/drain work without minting new workflow/effect keys; wait
for both service processes to stop. Preserve receiver receipts/source/coordinator
state and external approval verification keys separately. A lost/unknown external
result must be reconciled under its original key before dependent work resumes.
Restoring an older platform ledger does **not** undo an external effect or prove
that an absent later effect never happened. Do not reset a backend or erase its
receipt history to make a restore look clean.

Run the operator utility with access to the quiesced volume and a separate raw
32-byte backup key file (0600 or protected 0440 projection):

```sh
python -I -B -m eitl.runtime.backup backup \
  --register /state/data/register.sqlite3 --destination /operator/platform.aesgcm \
  --key-file /operator/backup-key
python -I -B -m eitl.runtime.backup restore \
  --backup /operator/platform.aesgcm --directory /operator/isolated-restore \
  --key-file /operator/backup-key
```

Both running entry points hold shared OS locks on the state directory. Backup
requires an exclusive lock, uses SQLite's backup API for the register and mandatory
logout sibling, checks integrity, and encrypts the complete pair with AES-256-GCM
and authenticated version metadata. It never copies a live `.db` beside WAL.
The utility bounds each database at 128 MiB and refuses larger exports, an existing
restore directory, invalid/tampered ciphertext and wrong keys. Scale storage and
export tooling explicitly before exceeding that bound. Temporary plaintext lives
only in a private operator directory. Export is operator-side and adds no Pod
network egress.

Verify the restored register, ledger, evidence, transcripts, current approval
keys/people and logout replay fingerprints in a new isolated directory/volume.
Reconcile retained receiver state under original keys, then point both processes
at that directory and recreate the Pod. Browser auth sessions/flows intentionally
sign out on restart; transcripts and logout replay fingerprints persist. The
local encrypted backup test proves this encryption mechanism only. Actual PVC,
cluster Secret storage, backup destination/KMS controls and production disaster
recovery remain checks against the installed infrastructure, never YAML claims.

## Repeating the native proof

The test is opt-in and uses generated local identities/model responses, actual
renderers/image/processes, a real dedicated PostgreSQL/Temporal installation and
an unchanged separate Blacksand sandbox cluster. No cloud account is used.
Provision a disposable Cilium cluster with Pod CIDR `10.52.0.0/16`, Service CIDR
`10.53.0.0/16`, no Flannel or competing policy engine, Cilium 1.18.3 in `always`
mode, `extraConfig.allow-localhost=policy`, and IPv6 disabled. Permit cluster
infrastructure/health explicitly; give only the `eitl-control` fixture unrestricted
network access. None of those infrastructure policies may select EITL endpoints.
The installed chart, pinned k3s/VM inputs, rendered Cilium configuration and
installation commands from this run are retained in `/tmp/eitl-deployment/`.
The existing shared sandbox cluster must retain its original floor and CNI.

Atomically acquire the lab marker with exclusive create and retain its exact
owner string. Never reuse somebody else's marker. Set these explicit inputs:

```sh
export EITL_LAB_HELD=1
export EITL_LAB_MARKER='<path of the marker you created>'
export EITL_LAB_OWNER='<the exact owner string you created>'
export EITL_SERVICE_KUBECTL='["/path/to/disposable-cluster-kubectl"]'
export EITL_SERVICE_RUNTIME='["/path/to/disposable-node-ctr","--namespace","k8s.io"]'
export BLACKSAND_KUBECTL='["/path/to/original-sandbox-kubectl"]'
export EITL_BLACKSAND=/path/to/accepted/blacksand
export EITL_LAB_HOST_ADDRESS='<host numeric address reachable from the disposable cluster>'
export EITL_SERVICE_IMAGE='<locally imported application image@sha256:digest>'
export EITL_NATIVE_PKI=/private/operator/generated-native-pki
export PYTHONDONTWRITEBYTECODE=1
```

The JSON command arrays can include the existing Lima wrapper, `shell`, the owned
VM name, `sudo`, `k3s`, then `kubectl` or `ctr`. The runtime command is trusted
operator authority, never mounted in EITL: it sends SIGKILL to the exact worker
container ID. Kubernetes credentials stay on the operator side.

On a fresh fixture cluster, run with the locked web/Temporal dependencies:

```sh
python -I -B tests/deployment_native_support.py \
  --pki "$EITL_NATIVE_PKI" --image "$EITL_SERVICE_IMAGE"
# Execute inside eitl-control/browser with the supplied kubectl command:
#   kubectl exec -n eitl-control browser -i -- python -I -B - < tests/deployment_temporal.py
# This registers eitl with 30-day retention and runs the live TLS negatives.
EITL_DEPLOYMENT_NATIVE=1 python -B -m pytest -p no:cacheprovider \
  --basetemp=/private/operator/deployment-evidence -m deep tests/test_deployment_native.py
```

`deployment_native_support.py` refuses to initialize over existing Temporal/control
namespaces. Generate new credentials for a new independent fixture; this is not a
procedure for recovering an uncertain production effect. For the listening host
controls, install an operator-owned HTTP listener on node port 18080 and add
`169.254.169.254/32` and `169.254.42.42/32` to the disposable node's loopback. The
unrestricted control must reach both aliases, node/API, unrelated Pod/Service,
public IPv4 and external/cluster TCP+UDP DNS before their EITL denials count.
Unavailable IPv6 is recorded as disabled, not a dual-stack passing result.

The proof uses the real reviewer route, a durable approval with worker loss and
original-key recovery, compatible baseline reuse by EngineeringRun, two actual
lead step-ups, a two-person answer-key revision and remote source CAS/replay.
Engineering queueing is an existing trusted operator ceremony: a fresh verified
engineer sign-in supplies its exact intent-bound attestation. The static engineer
directory supplies current role facts only; it cannot authorize that signature.
The source proof builds a local reference candidate; it does not merge an
unrun candidate or deploy an application. Original release/full-run gates remain.

The test retains platform DB snapshots, logs, prompts, audits and decoded histories
(including failures), then scans private canaries and live credential values before
closing its generated operator listeners. Treat snapshots as private artifacts.
The operator must export any older audit PVCs, remove only these owned fixture
namespaces/processes/keys, stop owned VM work and release only its own marker.
A prior installed ingress/controller, real OP, hosted source/model or production
storage encryption is not established by this fixture. Verify those exact
installation facts before admitting real traffic.
