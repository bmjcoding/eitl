"""Source provenance and bounded reads through the actual HTTPS operator/proxy."""

import json
import time
from contextlib import closing

import pytest

from eitl.canonical import digest
from eitl.git import GitError
from eitl.plugin import PluginRefused
from eitl.remote import RemotePlugin
from eitl.service_client import ServiceError, json_bytes
from remote_support import Lab


@pytest.fixture
def lab(tmp_path):
    value = Lab(tmp_path)
    try:
        yield value
    finally:
        value.close()


@pytest.mark.parametrize("protected", ["cases/cases.jsonl", "expected/answer_key.jsonl"])
def test_object_metadata_and_undo_do_not_authorize_another_path(lab, protected):
    repo, plugin = lab.remote_repo, lab.plugin
    main = repo.ref("refs/heads/main")
    original = repo.files(main)
    private = original[protected]
    with pytest.raises((PluginRefused, ServiceError)):
        repo.undo("prompts/classify.md", private, private, private)
    # An inert object can already be on disk. Reading its metadata must not
    # bless the association, and commit/import/ref endpoints each enforce it.
    aliased = original | {"prompts/classify.md": private}
    tree = lab.repo.tree(aliased)
    commit = lab.repo.commit(tree, main, "inert metadata fixture\n")
    assert repo.files(commit) == aliased
    with pytest.raises((PluginRefused, ServiceError)):
        repo.tree(aliased)
    with pytest.raises((PluginRefused, ServiceError)):
        repo.commit(tree, main, "refused alias\n")
    with pytest.raises((PluginRefused, ServiceError)):
        plugin.import_tree(repo, commit)
    with pytest.raises(GitError):
        repo.update("refs/heads/main", commit, main, "refused-alias")
    assert repo.ref("refs/heads/main") == main
    # Ordinary path-preserving composition still completes after the refusals.
    valid = repo.commit(repo.tree(original), main, "valid original paths\n")
    ref = plugin.import_tree(repo, valid)
    assert plugin.get_artifacts(ref, actor="bot")["prompts/classify.md"]["text"]


def _legacy_operation(lab, ids, repeats, check, key):
    request = {"kind": "baseline", "check_evidence_id": check["id"], "case_ids": ids, "repeats": repeats}
    with closing(lab.plugin_factory()) as p:
        operation = p.submit_run(request, idempotency_key=key)
    with lab.resource.db() as db:
        db.execute("INSERT INTO submissions VALUES (?,?,?,?,?)",
                   (key, "bot", digest(request), json_bytes(request), operation))
    return operation


def test_legacy_large_operation_remains_readable_and_cancellable(lab):
    from refunds.harness import RefundsHarness
    with closing(lab.plugin_factory()) as p:
        harness = RefundsHarness(p)
        fields = ("customer_name", "customer_email", "account_id", "message")
        cases = [harness.make_fixture(f"fixture-legacy-{n:03}", {k: f"fixture{n}" for k in fields})
                 for n in range(101)]
        p.conformance_load_fixtures(cases)
    ids = [c["case_id"] for c in cases]
    lab.case_grants["bot"].update(ids)
    check = lab.plugin.check([], base_ref=lab.base, idempotency_key="legacy-check")
    lab.resource.stop()
    launches = len(lab.executor._used_keys)
    operation = _legacy_operation(lab, ids, 10, check, "previously-admitted")
    client = RemotePlugin(lab.new_client(timeout_s=30), lab.contract)
    view = client.get_operation(operation)
    assert len(view["attempts"]) == 1010
    assert len({(a["case_id"], a["repeat"]) for a in view["attempts"]}) == 1010
    assert client.cancel(operation)["status"] in {"cancelling", "cancelled"}
    assert all(not a["counts_for_approval"] for a in client.get_operation(operation)["attempts"])
    assert len(lab.executor._used_keys) == launches
    # A target-result fixture exercises grading pages without executing the
    # legacy job. The actual authenticated resource/proxy/client still carry it.
    from eitl.evidence import record
    result_rows = [{"case_id": case, "repeat": repeat, "field": field, "result": "pass", "rev_id": None,
                    "expected_value": shape[1][0], "actual_value": shape[1][0]}
                   for case in ids for repeat in range(10) for field, shape in lab.contract.graded.items()]
    grading = record("grading", {"operation_id": operation, "evidence_id": check["id"],
        "answer_key_ref": lab.base, "answer_key_digest": lab.base, "grader_version": "wire-fixture",
        "expected_revisions": {}, "results": result_rows})
    original_factory = lab.resource.plugin_factory

    def factory():
        p = original_factory()
        p.grade = lambda *_args, **_kwargs: grading
        return p

    lab.resource.plugin_factory = factory
    try:
        assert client.grade(operation, answer_key_ref=lab.base) == grading
    finally:
        lab.resource.plugin_factory = original_factory
    # The total read budget covers the whole collection, not every page anew.
    short = lab.new_client(timeout_s=0.5)
    call = short.call

    def delayed(*args, **kwargs):
        answer = call(*args, **kwargs)
        time.sleep(0.2)
        return answer

    short.call = delayed
    started = time.monotonic()
    with pytest.raises(ServiceError, match="deadline"):
        RemotePlugin(short, lab.contract).get_operation(operation)
    assert time.monotonic() - started < 1.5
    assert len(lab.executor._used_keys) == launches


def test_pages_fit_byte_limit_even_with_maximum_model_metadata(lab):
    check = lab.plugin.check([], base_ref=lab.base, idempotency_key="byte-check")
    lab.resource.stop()
    ids = sorted(lab.case_grants["bot"])[:4]
    operation = _legacy_operation(lab, ids, 8, check, "byte-operation")
    usage = {k: "\x01" * 256 for k in ("provider", "model", "transport", "route")}
    usage |= {k: None for k in ("input_tokens", "output_tokens", "latency_ms")}
    with closing(lab.plugin_factory()) as p:
        rows = p._db.execute("SELECT case_id,repeat FROM attempts WHERE operation_id=?", (operation,)).fetchall()
        for case, repeat in rows:
            record = {"case_id": case, "repeat": repeat, "status": "pending",
                      "counts_for_approval": False, "model": [usage] * 16}
            p._db.execute("UPDATE attempts SET record=? WHERE operation_id=? AND case_id=? AND repeat=?",
                          (json.dumps(record), operation, case, repeat))
    client = lab.new_client(timeout_s=30)
    original_call = client.call
    pages = []

    def observe(operation, body=None, **kwargs):
        status, answer = original_call(operation, body, **kwargs)
        if operation == "get_operation":
            pages.append(answer["result"])
            assert len(json_bytes(answer)) <= 1024 * 1024
        return status, answer

    client.call = observe
    view = RemotePlugin(client, lab.contract).get_operation(operation)
    assert len(view["attempts"]) == len(rows)
    assert len(pages) > 1
    assert sum(len(page["attempts"]) for page in pages) == len(rows)
    assert all(a["model"] == [usage] * 16 for a in view["attempts"])


def test_new_oversized_submission_creates_no_queue_or_plugin_job(lab):
    check = lab.plugin.check([], base_ref=lab.base, idempotency_key="admission-check")
    lab.resource.stop()
    before = len(lab.executor._used_keys)
    request = {"kind": "baseline", "check_evidence_id": check["id"],
               "case_ids": [sorted(lab.case_grants["bot"])[0]], "repeats": 1001}
    with pytest.raises((PluginRefused, ServiceError)):
        lab.plugin.submit_run(request, idempotency_key="oversized")
    with lab.resource.db() as db:
        assert db.execute("SELECT count(*) FROM submissions").fetchone()[0] == 0
    with closing(lab.plugin_factory()) as p:
        assert p._db.execute("SELECT count(*) FROM operations").fetchone()[0] == 0
    assert len(lab.executor._used_keys) == before


def test_case_history_pages_keep_redaction_and_all_grade_rows(lab):
    case = sorted(lab.case_grants["bot"])[0]
    original = lab.plugin.get_case(case, actor="bot")
    field, shape = next(iter(lab.contract.graded.items()))
    rows = [{"case_id": case, "repeat": 0, "field": field, "result": "pass", "rev_id": None,
             "expected_value": shape[1][0], "actual_value": shape[1][0], "grading_id": digest({"row": n})}
            for n in range(1001)]
    original_factory = lab.resource.plugin_factory

    def factory():
        p = original_factory()
        get = p.get_case

        def view(case_id, *, actor):
            return get(case_id, actor=actor) | {"grades": rows}

        p.get_case = view
        return p

    lab.resource.plugin_factory = factory
    try:
        view = lab.plugin.get_case(case, actor="bot")
    finally:
        lab.resource.plugin_factory = original_factory
    assert view == original | {"grades": rows}
    assert not {"customer_email", "account_id", "message"}.intersection(view["view"])


def test_nested_usage_pages_preserve_all_records_and_bind_identity(lab):
    check = lab.plugin.check([], base_ref=lab.base, idempotency_key="usage-check")
    lab.resource.stop()
    case = sorted(lab.case_grants["bot"])[0]
    operation = _legacy_operation(lab, [case], 1, check, "usage-operation")
    usage = {k: "\x01" * 256 for k in ("provider", "model", "transport", "route")}
    usage |= {k: None for k in ("input_tokens", "output_tokens", "latency_ms")}
    records = [usage | {"input_tokens": n} for n in range(257)]
    with closing(lab.plugin_factory()) as p:
        record = {"case_id": case, "repeat": 0, "status": "pending", "counts_for_approval": False,
                  "model": records}
        p._db.execute("UPDATE attempts SET record=? WHERE operation_id=?", (json.dumps(record), operation))
    client = lab.new_client(timeout_s=30)
    call, pages = client.call, []
    changed = None

    def observe(name, body=None, **kwargs):
        status, answer = call(name, body, **kwargs)
        if name == "get_operation" and changed == "count":
            answer["result"]["attempts"][0]["model_count"] += 1
        if name == "get_model_usage":
            assert len(json_bytes(answer)) <= 1024 * 1024
            pages.append(answer["result"])
            if changed == "repeat":
                answer["result"]["repeat"] += 1
            elif changed == "digest":
                answer["result"]["model_digest"] = digest({"different": True})
            elif changed == "rows":
                answer["result"]["records"] = answer["result"]["records"][:-1]
            elif changed == "content":
                answer["result"]["records"][0]["input_tokens"] += 1
        return status, answer

    client.call = observe
    plugin = RemotePlugin(client, lab.contract)
    view = plugin.get_operation(operation)
    assert view["attempts"][0]["model"] == records
    assert len(pages) == 3
    assert sum(len(page["records"]) for page in pages) == len(records)
    launches = len(lab.executor._used_keys)
    for changed in ("repeat", "digest", "rows", "content", "count"):
        with pytest.raises(ServiceError, match="protocol"):
            plugin.get_operation(operation)
    changed = None
    assert plugin.cancel(operation)["attempts"][0]["model"] == records
    assert len(lab.executor._used_keys) == launches
