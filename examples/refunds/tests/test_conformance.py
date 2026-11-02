"""Step 2's exit: the conformance kit passes, including canary redaction, and
fails plugins that leak through any channel or harnesses that don't plant."""

import io
import logging
import os
from contextlib import contextmanager

import pytest

from eitl import conformance
from eitl.plugin import SourceRefused
from refunds.harness import RefundsHarness
from refunds.plugin import RefundsPlugin


def test_the_refunds_plugin_passes_the_conformance_kit(plugin):
    report = conformance.run(plugin, RefundsHarness(plugin))
    assert report.failures == []
    assert report.passed
    assert report.paths_covered == ["describe", "source_ingestion", "plant", "get_golden", "get_artifacts", "get_case",
                                    "grant_full_case", "check", "submit_run", "get_operation",
                                    "grade", "cancel", "cleanup"]
    assert report.source_variants == {"regular": "read", "file_symlink": "refused", "parent_symlink": "refused",
                                      "root_symlink": "refused", "hard_link": "refused"}
    assert report.untested == []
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


# -- Source ingestion: a symlink can't make an allowlisted name stand for case data ------------


def _target_with_case_export(tmp_path):
    """A copy of the target, its case file carrying a sensitive canary, and an
    export of that case file next to it, outside the target."""
    import json
    import shutil
    from pathlib import Path
    root = Path(__file__).resolve().parents[1]
    target = tmp_path / "target"
    shutil.copytree(root, target, ignore=shutil.ignore_patterns("tests", "__pycache__"))
    cases = target / "cases/cases.jsonl"
    rows = [json.loads(line) for line in cases.read_text().splitlines()]
    rows[0]["message"] = "STEP5_UNREDACTED_SYMLINK_CANARY"
    cases.write_text("".join(json.dumps(r) + "\n" for r in rows))
    export = tmp_path / "private-case-export.txt"
    export.write_text((target / "prompts/classify.md").read_text() + "\n" + cases.read_text())
    return target, export


@pytest.mark.parametrize("attack", ["file", "parent", "code", "hard_link", "root"])
def test_a_symlinked_source_file_or_directory_is_refused_at_ingestion(tmp_path, attack):
    """The review's leak: prompts/classify.md as a symlink to an export holding a
    valid prompt and the case file. The plugin used to follow it, pass
    conformance and hand the canary to the session assistant. A symlinked file,
    a symlinked directory on the way, or a symlinked code file is now refused
    before anything is read."""
    from eitl.execution import LocalExecutor
    from flow import IDENTITIES, LOCAL
    target, export = _target_with_case_export(tmp_path)
    if attack == "file":
        (target / "prompts/classify.md").unlink()
        (target / "prompts/classify.md").symlink_to(export)
    elif attack == "parent":
        elsewhere = tmp_path / "prompts-elsewhere"
        (target / "prompts").rename(elsewhere)
        (elsewhere / "classify.md").write_text(export.read_text())
        (target / "prompts").symlink_to(elsewhere, target_is_directory=True)
    elif attack == "code":
        (target / "refunds/leak.py").symlink_to(export)
    elif attack == "hard_link":  # a second name for the export, no symlink anywhere
        (target / "prompts/classify.md").unlink()
        os.link(export, target / "prompts/classify.md")
    else:  # the root itself is a link: the trust boundary is a real directory
        (target / "prompts/classify.md").write_text(export.read_text())
        alias = tmp_path / "alias"
        alias.symlink_to(target, target_is_directory=True)
        target = alias
    with pytest.raises(SourceRefused, match="not a regular file beneath the target root|not a real directory"):
        RefundsPlugin(target, tmp_path / "plugin.sqlite3", identities=IDENTITIES, executor=LocalExecutor(),
                      execution=LOCAL)


def test_regular_files_beneath_the_root_are_read_as_before(tmp_path):
    from eitl.execution import LocalExecutor
    from flow import IDENTITIES, LOCAL
    target, _ = _target_with_case_export(tmp_path)
    plugin = RefundsPlugin(target, tmp_path / "plugin.sqlite3", identities=IDENTITIES, executor=LocalExecutor(),
                           execution=LOCAL)
    artifacts = plugin.get_artifacts(plugin.describe()["source_ref"], actor="ana")
    assert sorted(artifacts) == ["prompts/classify.md", "rules/refunds.toml"]
    assert "CANARY" not in str(artifacts)
    plugin.close()


class NoHook(RefundsHarness):
    source_variant = None


class Crashing(RefundsHarness):
    @contextmanager
    def source_variant(self, kind, canary):
        with super().source_variant(kind, canary) as make:
            yield make if kind == "regular" else (lambda: (_ for _ in ()).throw(RuntimeError("boom")))


def test_without_the_hook_ingestion_is_reported_untested_not_passed(plugin):
    report = conformance.run(plugin, NoHook(plugin))
    assert "source_ingestion" not in report.paths_covered
    assert report.untested == ["source ingestion: the harness has no source_variant hook"]


def test_a_crash_is_not_a_source_refusal(plugin):
    report = conformance.run(plugin, Crashing(plugin))
    assert not report.passed
    assert any("crashed (RuntimeError), which is not a source refusal" in f for f in report.failures)


def test_a_plugin_that_follows_links_fails_the_kit(plugin, monkeypatch):
    """The kit's own negative control: the old, link-following ingestion."""
    from pathlib import Path

    import refunds.harness as harness
    import refunds.plugin as module
    monkeypatch.setattr(module, "read_source", lambda root: {
        p: (Path(root) / p).read_bytes() for p in module.DATA_FILES} | {
        f"refunds/{f.name}": f.read_bytes() for f in sorted((Path(root) / "refunds").glob("*.py"))})
    report = conformance.run(plugin, harness.RefundsHarness(plugin))
    assert not report.passed
    for kind in ("file_symlink", "parent_symlink", "root_symlink", "hard_link"):
        assert f"source ingestion: a {kind} source was read" in report.failures
    assert any(f.startswith("canary leaked via source") for f in report.failures)
