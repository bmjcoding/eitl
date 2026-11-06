"""Explicit opt-in: real rendered web/worker Pod, dedicated Temporal and Cilium.

Provision the empty owned fixture with deployment_native_support.py and the
pinned CNI/lab procedure in docs/deployment.md first. No implicit cloud setup.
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
