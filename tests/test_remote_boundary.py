"""Production adapter -> accepted service proxy -> authenticated operator resource."""

import json
from contextlib import closing

import pytest

from eitl import conformance
from eitl.canonical import digest
from eitl.plugin import PluginRefused
from eitl.service_client import ServiceError
from refunds.harness import RefundsHarness
from remote_support import Lab


@pytest.fixture
def lab(tmp_path):
    lab = Lab(tmp_path)
    try:
        yield lab
    finally:
        lab.close()


def test_real_proxy_all_operations_conformance(lab):
    with closing(lab.plugin_factory()) as local:
        class Harness(RefundsHarness):
            def load_fixtures(self, cases):
                super().load_fixtures(cases)
                for grant in lab.case_grants.values():
                    grant.update(c["case_id"] for c in cases)

            def advance(self):
                import time
                time.sleep(0.01)
        report = conformance.run(lab.plugin, Harness(local))
    assert report.passed, (report.failures, report.paths_covered)
    assert set(report.paths_covered) >= {"check", "grade", "cancel", "grant_full_case", "submit_run"}
    assert not hasattr(lab.plugin, "run_pending")
    assert not hasattr(lab.plugin, "recover_receipts")


def test_check_original_key_and_non_dispatching_read(lab):
    p = lab.plugin
    count = len(lab.executor._used_keys)
    with pytest.raises(PluginRefused, match="unknown_result"):
        p.read_check(idempotency_key="missing", request_digest=digest({}), budget_s=0)
    assert len(lab.executor._used_keys) == count
    check = p.check([], base_ref=lab.base, idempotency_key="original-key")
    assert check["passed"]
    assert p.check([], base_ref=lab.base, idempotency_key="original-key") == check
    assert len(lab.executor._used_keys) == count + 1
    lab.command("rotate")
    assert p.check([], base_ref=lab.base, idempotency_key="original-key") == check
    assert len(lab.executor._used_keys) == count + 1
    with pytest.raises(PluginRefused, match="idempotency_key_reused"):
        p.check([], base_ref="sha256:" + "0" * 64, idempotency_key="original-key")
    assert len(lab.executor._used_keys) == count + 1


def test_wrong_actor_case_signature_and_source_grants(lab):
    p = lab.plugin
    token = p.grant_full_case("case_002", actor="ana")
    assert p.get_full_case("case_002", token=token, actor="ana")["case_id"] == "case_002"
    for case, actor in (("case_003", "ana"), ("case_002", "ben"), ("case_002", "eng")):
        with pytest.raises(PluginRefused):
            p.get_full_case(case, token=token, actor=actor)
    for changes in ({"aud": "wrong"}, {"sub": "wrong"}, {"scope": "wrong"}, {"exp": 1}, {"actors": ["ana"]},
                    {"cases": ["case_003"]}):
        lab.tokens["plugin"].write_text(lab.jwt(**changes))
        with pytest.raises((ServiceError, PluginRefused)):
            p.get_case("case_002", actor="bot")
    lab.tokens["plugin"].write_text(lab.jwt())
    from fake_idp import compact, rs256, rsa_key
    claims = {"iss": lab.issuer, "aud": "urn:run.blacksand:plugin", "sub": "eitl", "scope": "plugin.call",
              "iat": __import__("time").time(), "exp": __import__("time").time() + 300}
    lab.tokens["plugin"].write_text(compact({"alg": "RS256", "kid": "resource-key", "typ": "at+jwt"},
                                            claims, rs256(rsa_key("forged"))))
    with pytest.raises(ServiceError):
        p.describe()
    lab.tokens["plugin"].write_text(lab.jwt())
    assert p.describe()["source_ref"] == lab.base
    lab.remote_repo.repository = "other/repository"
    with pytest.raises((PluginRefused, ServiceError)):
        lab.remote_repo.ref("refs/heads/main")
    lab.remote_repo.repository = "configured/repository"
    with pytest.raises((PluginRefused, ServiceError)):
        lab.remote_repo.ref("refs/heads/eitl/other/2026-W45")


def test_capability_closed_fields_tls_and_no_arbitrary_dispatch(lab):
    cap = json.loads(lab.capability.read_text())
    for patch in ({"schema": "wrong"}, {"service": "other"}, {"epoch": True}, {"expires_at": float("inf")},
                  {"token": "bad\r\nHost: other"}, {"extra": "x"}):
        lab.capability.write_text(json.dumps(cap | patch))
        with pytest.raises(ServiceError):
            lab.plugin.describe()
    lab.capability.write_text(json.dumps(cap))
    with pytest.raises(ServiceError):
        lab.new_client(origin=f"https://127.0.0.1:{lab.proxy_port}").call("describe", {})
    from remote_support import certificate
    from eitl.remote import RemotePlugin
    wrong = lab.root / "wrong-ca"
    wrong.mkdir()
    ca, key = certificate(wrong)
    try:
        with pytest.raises(ServiceError):
            RemotePlugin(lab.new_client(ca_file=ca), lab.contract).describe()
    finally:
        key.write_bytes(b"\0" * key.stat().st_size)
        key.unlink()
    for op in ("execute", "run_pending", "recover_receipts"):
        with pytest.raises(ServiceError):
            lab.client.call(op, {})
    assert lab.client.call("describe", {"actor": "bot", "unknown": "x"})[0] == 403


def test_lost_check_response_restart_and_original_receipt_recovery(tmp_path):
    from test_attempt_recovery import Lab as ReceiptLab, FAKE_EXECUTION
    from refunds.plugin import RefundsPlugin
    from flow import IDENTITIES, TARGET
    from eitl.operator.resource import Resource
    operator = tmp_path / "operator"
    operator.mkdir()
    receipt = ReceiptLab(operator)
    from datetime import timedelta
    from eitl.ids import utc_now
    offset = [timedelta()]
    def factory():
        return RefundsPlugin(TARGET, operator / "plugin.sqlite3", identities=IDENTITIES,
                             executor=receipt.executor(), execution=FAKE_EXECUTION, clock=lambda: utc_now() + offset[0])
    lab = Lab(tmp_path / "http", factory=factory)
    try:
        receipt.control(hold_record=True)
        with pytest.raises(PluginRefused, match="unknown_result"):
            lab.plugin.check([], base_ref=lab.base, idempotency_key="original")
        assert receipt.launches() == 1
        lab.resource.stop()
        receipt.control()
        receipt.release("check/original")
        offset[0] = timedelta(minutes=2)  # the persisted receipt backoff becomes due
        old = lab.resource
        # New runner/resource and fresh connections over retained queue+plugin state.
        lab.resource = Resource(**{k: getattr(old, k) for k in (
            "plugin_factory", "contract", "queue_path", "repository", "repo", "plugin_auth", "source_auth",
            "actors", "case_grants", "source_actors", "source_refs", "max_jobs")})
        lab.server.resource = lab.resource
        lab.resource.start(tick_s=0.01, recovery_s=0.02)
        import time
        until = time.monotonic() + 10
        while True:
            try:
                result = lab.plugin.read_check(idempotency_key="original", request_digest=digest({"patches": [], "base_ref": lab.base}))
                break
            except PluginRefused:
                assert time.monotonic() < until
                time.sleep(0.02)
        assert result["passed"]
        assert lab.plugin.check([], base_ref=lab.base, idempotency_key="original") == result
        lab.command("rotate")
        assert lab.plugin.check([], base_ref=lab.base, idempotency_key="original") == result
        assert receipt.launches() == 1
        assert any("--replay-only" in run for run in receipt.runs())
        before = receipt.launches()
        with pytest.raises(PluginRefused):
            lab.plugin.read_check(idempotency_key="missing", request_digest=digest({}))
        assert receipt.launches() == before
    finally:
        lab.close()


def test_long_operator_check_uses_short_calls_and_rotation_keeps_original_key(lab):
    import threading
    import time
    from eitl.remote_contract import SCHEMA, request_id
    entered, release = threading.Event(), threading.Event()
    original = lab.executor.run
    def delayed(request):
        entered.set()
        assert release.wait(5)
        return original(request)
    lab.executor.run = delayed
    args = {"patches": [], "base_ref": lab.base, "idempotency_key": "long-original"}
    before = len(lab.executor._used_keys)
    try:
        started = time.monotonic()
        status, reply = lab.client.call("check", {"schema": SCHEMA, "actor": "bot",
            "request_id": request_id("check", "bot", args), **args})
        assert status == 200 and reply["result"]["state"] in {"queued", "running"}
        assert time.monotonic() - started < .5
        assert entered.wait(2)
        # This receipt read must not block behind the executing check or invoke it.
        started = time.monotonic()
        with pytest.raises(PluginRefused, match="unknown_result"):
            lab.plugin.read_check(idempotency_key="long-original", request_digest=digest({
                "patches": [], "base_ref": lab.base}))
        assert time.monotonic() - started < .5
        lab.command("rotate")
        assert lab.plugin.get_case("case_002", actor="ana")["case_id"] == "case_002"
        release.set()
        result = lab.plugin.check([], base_ref=lab.base, idempotency_key="long-original")
        assert result["passed"] and len(lab.executor._used_keys) == before + 1
    finally:
        release.set()
