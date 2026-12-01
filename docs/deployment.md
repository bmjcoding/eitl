# Portable deployment

A deployment is one `deployment.toml`, public web, people and contract files, external private
files, and an operator-initialized SQLite volume. Processes:

```sh
python -I -B -m eitl.runtime web|worker|check --config /config/deployment.toml
python -I -B -m eitl.health web|worker --config /config/deployment.toml   # exec probes
```

`check` validates the composition without a listener. There is no default factory, development mode,
local target, executor, provider fallback, or HTTP health or control API. Probes check the web TLS
owner's response and the worker's fresh polling and sweep observations for this process instance.
Web registers use the live sign-in adapter; the worker verifies as its `reader` identity.

## `deployment.toml`

Top-level fields are exactly these; missing or unknown fields and other backends refuse.

| Field | Constraint |
|---|---|
| `schema` | `run.blacksand.eitl.deployment/1` |
| `register` | The initialized register file: mode 0600, in a 0700 directory owned by the process user, with its `.web-logout.sqlite3` sibling |
| `web_file` | Web TOML ([web](web.md#configuration)) without `development`, with `seal_keys_file` and a `proxy` table per provider matching `[proxy]` |
| `contract_file` | Public JSON exported operator-side with `eitl.runtime.config.contract_document(contract)` |
| `reader` | The worker's automation identity, `[A-Za-z0-9_.:-]{1,128}`, is separate from the people file |
| `engineering_directory_file` | `{"profile": "<profile>", "engineers": [...]}`: people from the people file, re-read on every lookup; it grants only the engineer role for background ownership checks, never signing |
| `[proxy]` | `origin`, numeric `dial_address`, `ca_file`, private `capability_file`, `service` |
| `[source]` | `backend = "remote-reference"`, `repository` |
| `[coordinator]` | `backend = "remote-reference"` |
| `[model]` | `backend = "responses-proxy"`, `assistant`, `reviewer`, `reviewer_prompt_file`, `reviewer_version` |
| `[temporal]` | `topology = "dedicated-postgresql-1.32.1"`, numeric `address` on port 7233, `server_name`, `namespace = "eitl"`, `ca_file`, `cert_file`, private `key_file` |
| `[tls]` | `port` (1024 to 65535), `ca_file`, `cert_file`, private `key_file` |

- Paths are absolute or relative to the file naming them. Use regular files and disallow writes
  by the group and other users. Private files also disallow other access and must belong to root
  or the process user.
  Projected Secret symlinks work. ConfigMaps use 0444, Secret files 0440 with the Pod's `fsGroup`.
- The web, people and seal files, seal keys and OIDC client secrets go through one bounded reader
  that checks the opened descriptor (64 KiB, keys 4 KiB). Other files are checked by path before
  their bounded read or use, so deliver all of them on mounts the processes can't write.
- `remote-reference` is `RemoteRepo`/`RemoteGitRef`/`GitShipping` on one operator bare repository,
  or the operator's `LocalCoordinator`; `responses-proxy` is `ResponsesProvider` with these models.
- Temporal mTLS authenticates clients through a private frontend CA. Issue certificates from
  that CA only to this installation because clients can access the namespace.

## Initialize

1. Provision the operator resource, target store, runner receipts and one source repository, with
   the exact actors, cases, repository and refs ([remote boundary](remote-boundary.md)).
2. Run `eitl.conformance.run(remote_plugin, operator_harness)` against the real binding; export the
   report, `plugin.profile().document()` and the golden membership (`golden.FIELDS`).
3. Deliver the seal keys and web and people files, then run the operator tool from a synced checkout:

   ```sh
   PYTHONPATH=src uv run --frozen python -B deploy/initialize.py --directory /operator/new-platform-state \
     --web-file /operator/web.toml --profile-file /operator/profile.json \
     --report-file /operator/conformance.json --golden-file /operator/golden.json
   ```

   It requires all thirteen kit-0.2 phases and every typed report field, refuses an existing
   directory, a wrong profile or protocol, development configuration or missing keys, and writes
   zero approvals. Copy the result into the volume with its logout sibling, UID/GID 10001 and
   private modes; startup performs no migration or copy.
4. Adopt the membership with three `Register.sign_founding` commands from distinct freshly signed-in
   people including the expert lead, each with its own attestation.
5. Record `qualify(composition.reviewer, expert_labelled_redacted_set)`. The reviewer withholds
   labels and the gate stays blocked until the qualification passes.
6. Run `check`, then start web and worker; startup never dispatches, moves a ref or makes a ledger.

## Image and Kubernetes

`deploy/Dockerfile` pins Python and uv by digest and installs `deploy/requirements.txt` wheel-only
with `--require-hashes --no-deps`. `.dockerignore` keeps targets, tests, the operator and executors
out of every layer, so the image holds no case data, executor, kubectl, git, kubeconfig or
credential. Regenerate and compare the requirements before every build:

```sh
uv export --locked --no-default-groups --group web --group temporal --no-dev -o deploy/requirements.txt
docker build --platform linux/arm64 --provenance=false -f deploy/Dockerfile -t eitl-local:built .
python -I -B deploy/kubernetes/render.py install.json > objects.json
```

`render.py` takes exactly `schema` (`run.blacksand.eitl.kubernetes/1`), `name`,
`namespace`, `image` (`registry/name@sha256:...`, never a tag), `storage_class`, `storage_size`
(`1Gi` to `999Gi`), `config_map`, `keys_secret`, `public_origin` (HTTPS, port 443), `https_port`,
`ingress` (`namespace`, `labels`, `port`, `class`, `certificate_secret`, `upstream_ca_secret`),
`proxy` and `temporal` peers (`namespace`, `labels`, `port`; Temporal 7233), `resolver` (`null` for
numeric addresses, else a peer on 53) and `enforcement` (`cilium` or `eks-strict`). It validates
digest syntax only; verifying the image is the operator's job.

It emits one `Recreate` replica: one Pod with web and worker containers and one PVC, which needs
local filesystem semantics (SQLite locking and `flock`). A StorageClass or Secret name doesn't make
storage encrypted: verify the live PVC, the cluster's Secret storage and the backup destination's
KMS and access controls on the installed infrastructure. The Pod has restricted Pod
Security, no RBAC or service-account token, UID/GID 10001, read-only root, no capabilities,
`RuntimeDefault` seccomp, finite resources and 35 s termination grace (worker 10 s, web 5 s). The
Service is HTTPS 443 to uvicorn; the NGINX Ingress verifies the upstream CA and hostname and sets
`enable-access-log: "false"` (verify the controller's effective logging). The worker is ready only
after mTLS, a startup sweep, observed namespace retention and polling, and a recent sweep.

## Dedicated Temporal and PostgreSQL

`deploy/temporal/render.py` pins server and admin-tools 1.32.1 and PostgreSQL 17.6 by digest and
takes exactly `namespace`, `eitl_namespace`, `eitl_labels`, `operator_namespace`,
`operator_labels`, `storage_class`, numeric `postgres_address` and `frontend_address`, `server_name`
and `keys_secret`. It emits no UI and no HTTP frontend; only 7233 is exposed. PostgreSQL accepts
certificate-authenticated TLS as user `temporal` with no password; issue its server certificate for
`eitl-postgres` and the fixed Service IP, which the pinned driver verifies. The server Secret holds
`frontend-ca.pem`, `frontend{,-key}.pem`, `system-client{,-key}.pem`, `db-ca.pem`,
`db-server{,-key}.pem` and `db-client{,-key}.pem`, from separate frontend and database CAs; EITL
gets only the frontend CA and a client pair.

Apply PostgreSQL, then the `temporal-schema` Job (`temporal-sql-tool` for `temporal` and
`temporal_visibility`); never rerun creation over deployed state. Then start the frontend and
register `eitl` with 30-day retention through an authenticated SDK connection
(`RegisterNamespaceRequest`). Shared Temporal is refused: it would need a ClaimMapper and Authorizer.

## Network enforcement

Policies default-deny both directions; egress reaches only the proxy and the Temporal frontend.
NetworkPolicy needs an enforcing CNI. `cilium` assumes Cilium 1.18.3 with `policyEnforcementMode=always` and
`extraConfig.allow-localhost=policy`, and adds host, remote-node and world denies. `eks-strict`
emits portable policies only: the operator must enable `enableNetworkPolicy=true` on the VPC CNI
add-on, set `NETWORK_POLICY_ENFORCING_MODE=strict` on `aws-node`, and verify node, metadata and
address-family enforcement on that cluster before admission.

## Backup and restore

Stop admission and both processes first. Restoring an older ledger never undoes an external effect
or proves a later one absent: reconcile under the original keys before dependent work resumes.

```sh
python -I -B -m eitl.runtime.backup backup --register /state/data/register.sqlite3 \
  --destination /operator/platform.aesgcm --key-file /operator/backup-key
python -I -B -m eitl.runtime.backup restore --backup /operator/platform.aesgcm \
  --directory /operator/isolated-restore --key-file /operator/backup-key
```

The key file is 32 raw bytes (0600, or a protected 0440 projection). Backup takes an exclusive lock
on the state directory (running processes hold shared ones), copies the register and its logout
sibling with SQLite's backup API, checks integrity, and encrypts both with AES-256-GCM. Each database
is at most 128 MiB. Restore refuses an existing directory, tampered ciphertext and wrong keys.
The backup holds only these two databases. Back up approval keys separately, and preserve the
operator's queue database, runner receipts, source repository with its reflog and provenance, target
store and coordinator state separately too. Restore and reconcile them with the platform under the
original keys; never reset a backend or delete its receipt history to make a restore look clean.

## Native deployment test

`tests/test_deployment_native.py` (`-m deep`, `EITL_DEPLOYMENT_NATIVE=1`) runs the real stack on a
disposable Cilium cluster beside a Blacksand sandbox cluster. Its docstring lists the cluster
profile, inputs and preparation; its snapshots, logs and decoded histories go to
`--basetemp=evidence/<run>`.
