"""Worker Activities keep key configuration local and forward it to their registers."""

import pytest
from helpers import IDENTITIES, SwitchGate, drive, new_register
from test_seals import clear, real_clear
from test_signing_identity import TEST_SEALS

from eitl.identity import DEVELOPMENT_SIGNING
from eitl.seals import DEVELOPMENT_SEAL


def test_activities_verify_with_configured_keys_and_explicit_development_mode(tmp_path):
    pytest.importorskip("temporalio")
    from eitl.durable.activities import Activities
    from eitl.seals import SealKeys
    path = tmp_path / "r.sqlite3"
    seed = new_register(path)
    ruling, adapter, policy = real_clear(seed)
    subject = seed.get(ruling).subject_id
    seed.close()
    for keys, expected in ((TEST_SEALS, True), (None, False),
                           (SealKeys("wrong", {"wrong": b"another synthetic seal key......."}), False)):
        activities = Activities(path, lambda: None, identities=adapter, signing=policy, seals=keys)
        with activities._register() as reg:
            assert reg.tripwire_cleared(subject) is expected
    dev_path = tmp_path / "development.sqlite3"
    seed = new_register(dev_path)
    ruling = drive(seed, "draft")
    clear(seed, ruling)
    subject = seed.get(ruling).subject_id
    seed.close()
    activities = Activities(dev_path, lambda: None, identities=IDENTITIES, gates=SwitchGate(),
                            signing=DEVELOPMENT_SIGNING, seals=DEVELOPMENT_SEAL, development=True)
    with activities._register() as reg:
        assert reg.tripwire_cleared(subject)
