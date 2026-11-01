"""Step 2's exit: the conformance kit passes, including canary redaction, and
fails plugins that leak through any channel or harnesses that don't plant."""

import io
import logging

import pytest

from eitl import conformance
from refunds.harness import RefundsHarness
from refunds.plugin import RefundsPlugin


def test_the_refunds_plugin_passes_the_conformance_kit(plugin):
    report = conformance.run(plugin, RefundsHarness(plugin))
    assert report.failures == []
    assert report.passed
    assert report.paths_covered == ["describe", "plant", "get_golden", "get_case",
                                    "grant_full_case", "check", "submit_run", "get_operation",
                                    "grade", "cancel", "cleanup"]
    assert report.cleanup["fixture_cases_removed"] == conformance.FIXTURE_COUNT
    assert report.cleanup["captured_files_purged"] > 0
    assert "not accuracy evidence" in report.note


def test_fixture_cleanup_keeps_files_that_real_runs_share(plugin):
    clean = plugin.check([], base_ref=plugin.describe()["source_ref"])
    real = plugin.submit_run({"kind": "baseline", "check_evidence_id": clean["id"],
                              "case_ids": ["case_001"], "repeats": 1}, idempotency_key="real")
    plugin.run_pending()
    assert conformance.run(plugin, RefundsHarness(plugin)).passed
    (attempt,) = plugin._attempts(real)
    for key in attempt["files"].values():
        plugin._blob(key)  # still retained
    assert plugin.grade(real)["results"]


# -- plugins built to leak, one channel each ---------------------------------

class LeaksInView(RefundsPlugin):
    def get_case(self, case_id, *, actor):
        view = super().get_case(case_id, actor=actor)
        view["view"]["message"] = self._case(case_id)["message"]
        return view


class LeaksAfterGrading(RefundsPlugin):
    def get_case(self, case_id, *, actor):
        view = super().get_case(case_id, actor=actor)
        if view["grades"]:
            view["view"]["message"] = self._case(case_id)["message"]
        return view


class LeaksWhileRunning(RefundsPlugin):
    def get_operation(self, operation_id):
        view = super().get_operation(operation_id)
        if view["status"] in ("queued", "running"):
            view["debug"] = self._case(view["attempts"][0]["case_id"])["message"]
        return view


class LeaksInToken(RefundsPlugin):
    def grant_full_case(self, case_id, *, actor):
        token = super().grant_full_case(case_id, actor=actor)
        return self._case(case_id)["customer_name"] + ":" + token

    def get_full_case(self, case_id, *, token, actor):
        return super().get_full_case(case_id, token=token.rsplit(":", 1)[-1], actor=actor)


class LeaksInRefusals(RefundsPlugin):
    def get_full_case(self, case_id, *, token, actor):
        try:
            return super().get_full_case(case_id, token=token, actor=actor)
        except Exception as exc:
            raise type(exc)("grant", f"{exc} for {self._case(case_id)['customer_email']}") from None


class LeaksInEvidence(RefundsPlugin):
    def get_operation(self, operation_id):
        view = super().get_operation(operation_id)
        for attempt in view["attempts"]:
            if attempt.get("output_digest"):
                attempt["output"] = self._blob(attempt["output_digest"]).decode()
        return view


class LeaksEmailOnly(RefundsPlugin):
    def get_case(self, case_id, *, actor):
        view = super().get_case(case_id, actor=actor)
        view["view"]["customer_email"] = self._case(case_id)["customer_email"]
        return view


class LeaksToStdout(RefundsPlugin):
    def grant_full_case(self, case_id, *, actor):
        print("granting", self._case(case_id)["account_id"])
        return super().grant_full_case(case_id, actor=actor)


SINK = io.StringIO()
PRIVATE = logging.getLogger("private-sink")


class LeaksToAPrivateLogger(RefundsPlugin):
    def grant_full_case(self, case_id, *, actor):
        PRIVATE.info("full customer %s", self._case(case_id)["customer_name"])
        return super().grant_full_case(case_id, actor=actor)


@pytest.fixture
def private_logger():
    handler = logging.StreamHandler(SINK)
    PRIVATE.addHandler(handler)
    PRIVATE.propagate, PRIVATE.level = False, logging.INFO
    yield
    PRIVATE.removeHandler(handler)


@pytest.mark.parametrize("cls, channel", [
    (LeaksInView, "get_case"),
    (LeaksAfterGrading, "get_case"),
    (LeaksWhileRunning, "get_operation"),
    (LeaksInToken, "grant_full_case"),
    (LeaksInRefusals, "get_full_case error"),
    (LeaksInEvidence, "get_operation"),
    (LeaksEmailOnly, "get_case"),
    (LeaksToStdout, "logs or stdio"),
    (LeaksToAPrivateLogger, "logs or stdio"),
])
def test_the_kit_catches_a_canary_on_every_channel(make_plugin, private_logger, cls, channel):
    plugin = make_plugin(cls)
    report = conformance.run(plugin, RefundsHarness(plugin))
    assert not report.passed
    assert f"canary leaked via {channel}" in report.failures


class PlantsAllButEmail(RefundsHarness):
    def make_fixture(self, case_id, canaries):
        fixture = super().make_fixture(case_id, canaries)
        fixture["customer_email"] = "unplanted@example.test"
        return fixture


def test_the_kit_proves_every_field_was_planted_not_just_one(make_plugin):
    # The email is left unplanted while the plugin leaks it.
    plugin = make_plugin(LeaksEmailOnly)
    report = conformance.run(plugin, PlantsAllButEmail(plugin))
    assert not report.passed
    assert ("get_full_case: customer_email was not planted, so its redaction can't be proven"
            in report.failures)


def test_the_kit_scans_declared_sinks(plugin):
    class WritesATraceFile(RefundsHarness):
        def sinks(self):
            return {"traces": "span name=grant case=" + self.plugin._case(self.last)["message"]}

        def load_fixtures(self, cases):
            self.last = cases[0]["case_id"]
            super().load_fixtures(cases)

        def remove_fixtures(self):
            self.trace = self.sinks()  # read before the fixture is gone
            self.sinks = lambda: self.trace
            return super().remove_fixtures()

    report = conformance.run(plugin, WritesATraceFile(plugin))
    assert "canary leaked via sink traces" in report.failures
