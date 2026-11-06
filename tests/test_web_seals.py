"""The app owns its seal configuration, including explicit development consent."""

import asyncio

import pytest
from fake_idp import SECRET
from helpers import IDENTITIES, SwitchGate, drive, new_register
from test_seals import clear
from test_signing_identity import TEST_SEALS
from web_support import PEOPLE, SERVICE

from eitl.identity import DEVELOPMENT_SIGNING
from eitl.register import Register
from eitl.seals import DEVELOPMENT_SEAL, SealKeys
from eitl.web.app import App
from eitl.web.config import load, parse


def startup(app):
    sent = []
    async def run():
        messages = iter([{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}])
        async def receive():
            return next(messages)
        async def send(message):
            sent.append(message["type"])
        await app({"type": "lifespan"}, receive, send)
    try:
        asyncio.run(run())
        return sent[0]
    finally:
        app._pool.submit(app.close).result()


@pytest.mark.parametrize("wiring", ["missing", "dropped", "substituted", "development_refused", "development"])
def test_the_app_requires_its_own_explicit_keys(tmp_path, wiring):
    development = wiring == "development"
    keys = (None if wiring == "missing" else DEVELOPMENT_SEAL if wiring.startswith("development") else TEST_SEALS)
    config = parse(SERVICE | {"development": development}, PEOPLE, secrets={"corp": SECRET}, seals=keys)
    def factory(identities, signing, seals):
        if wiring == "dropped":
            seals = None
        if wiring == "substituted":
            seals = SealKeys("other", {"other": b"different synthetic seal key....."})
        if wiring.startswith("development"):
            signing = DEVELOPMENT_SIGNING
        return Register(tmp_path / "r.sqlite3", identities=identities, signing=signing, seals=seals,
                        development=wiring.startswith("development"), gates=SwitchGate())
    result = startup(App(config, factory))
    assert result == ("lifespan.startup.complete" if development else "lifespan.startup.failed")


def test_a_real_configured_register_never_counts_a_development_seal(tmp_path):
    path = tmp_path / "r.sqlite3"
    dev = new_register(path)
    ruling = drive(dev, "draft")
    clear(dev, ruling)
    subject = dev.get(ruling).subject_id
    dev.close()
    reg = Register(path, identities=IDENTITIES, signing=DEVELOPMENT_SIGNING, development=True,
                   seals=TEST_SEALS, gates=SwitchGate())
    try:
        assert not reg.tripwire_cleared(subject)  # even a development signing policy cannot relabel the key
    finally:
        reg.close()


def test_web_file_configuration_loads_seal_files_and_passes_them_to_its_factory(tmp_path):
    import tomllib
    from fake_idp import ISSUER
    (tmp_path / "key").write_bytes(TEST_SEALS.keys["test"])
    (tmp_path / "approval.toml").write_text('active = "test"\n[keys]\ntest = "key"\n')
    (tmp_path / "secret").write_text(SECRET)
    (tmp_path / "people.toml").write_text(
        f'[[principal]]\nissuer = "{ISSUER}"\nsubject = "sub-ana"\nperson = "ana"\n')
    service = f'''public_origin = "https://eitl.test"
people = "people.toml"
seal_keys_file = "approval.toml"
[providers.corp]
issuer = "{ISSUER}"
client_id = "eitl"
client_secret_file = "secret"
[providers.corp.levels.approve]
acr = ["phr"]
'''
    (tmp_path / "web.toml").write_text(service)
    config = load(tmp_path / "web.toml")
    assert config.seals.keys == TEST_SEALS.keys
    received = []
    def factory(identities, signing, seals):
        received.append(seals)
        return Register(tmp_path / "r.sqlite3", identities=identities, signing=signing, seals=seals,
                        gates=SwitchGate())
    assert startup(App(config, factory)) == "lifespan.startup.complete"
    assert received == [config.seals]
    assert TEST_SEALS.keys["test"].decode() not in repr(config)
    assert tomllib.loads(service)["seal_keys_file"] == "approval.toml"


def test_the_ruling_page_counts_only_verified_approvals_but_keeps_the_api_audit(tmp_path):
    from web_support import Web
    from helpers import rid
    web = Web(tmp_path)
    try:
        ruling = drive(web.seed, "proposed")
        found = web.seed.get(ruling)
        marker = "SQL-APPROVAL-CANARY"
        web.seed._db.execute("INSERT INTO signatures (id, request_id, ruling_id, subject_id, epoch, signer, roles, "
                             "capacity, decision, reason, at) VALUES (?, ?, ?, ?, ?, 'lee', '[\"expert_lead\"]', "
                             "'lead', 'approve', ?, 'now')", (rid(), rid(), ruling, found.subject_id, found.epoch, marker))
        b = web.sign_in("sub-ben")
        assert marker not in b.get(f"/rulings/{ruling}").text
        audit = b.get(f"/api/rulings/{ruling}").json()["signatures"]
        assert audit[-1]["reason"] == marker and audit[-1]["verified"] is False
    finally:
        web.close()
