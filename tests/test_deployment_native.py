"""Explicit opt-in: real rendered web/worker Pod, dedicated Temporal and Cilium.

The cluster is a disposable Cilium cluster (Pods 10.52.0.0/16, Services
10.53.0.0/16, no IPv6, the policy profile in docs/deployment.md) beside a
Blacksand sandbox cluster. No implicit cloud setup.

Inputs: EITL_DEPLOYMENT_NATIVE=1; EITL_LAB_HELD=1, EITL_LAB_MARKER and
EITL_LAB_OWNER (a marker file you created exclusively, and its owner string);
EITL_SERVICE_KUBECTL and EITL_SERVICE_RUNTIME (JSON argv for the disposable
cluster's kubectl and ctr); BLACKSAND_KUBECTL; EITL_BLACKSAND;
EITL_LAB_HOST_ADDRESS; EITL_SERVICE_IMAGE (image@sha256:...); EITL_NATIVE_PKI.

Prepare: `python -I -B tests/deployment_native_support.py --pki
"$EITL_NATIVE_PKI" --image "$EITL_SERVICE_IMAGE"` (it refuses existing
Temporal or control namespaces); run tests/deployment_temporal.py inside the
eitl-control/browser Pod to register `eitl` and run the TLS negative
controls; give the node an operator-owned listener on port 18080 and the
loopback aliases 169.254.169.254/32 and 169.254.42.42/32. Pass
--basetemp=evidence/<run> for the private snapshots, logs and decoded histories.
"""

import os

import pytest

pytestmark = pytest.mark.deep


def test_portable_composition_end_to_end_on_native_enforcement(tmp_path):
    if os.environ.get("EITL_DEPLOYMENT_NATIVE") != "1":
        pytest.skip("requires explicit deployment-native fixture and owned lab marker")
    from deployment_native_flow import Proof

    proof = Proof(tmp_path)
    try:
        for name in (
            "operator",
            "package_proxy",
            "initialized_state",
            "seed_pvc_and_start",
            "web_session",
            "workflow_and_worker_loss",
            "confinement",
            "engineering_source_revision",
            "attach_and_sign",
            "logout_and_rotate",
            "persistence_and_backup",
            "temporal_persistence",
        ):
            getattr(proof, name)()
    finally:
        # Preserve failed as well as successful DB/log/history evidence before
        # the operator tears down this fixture. Secrets are never printed.
        if proof.lab:
            try:
                proof.capture()
            finally:
                proof.lab.close()
