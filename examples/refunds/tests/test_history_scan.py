"""The history scan sees what history stores: positive controls, each a planted
canary the scan must find, wherever Temporal would keep it."""

import base64
import json

import pytest

from history_scan import readable

CANARY = "CANARYscan5e1f"


def payload(data: bytes, **metadata) -> dict:
    return {"metadata": {k: base64.b64encode(v).decode() for k, v in metadata.items()},
            "data": base64.b64encode(data).decode()}


def failure(payloads) -> dict:
    return {"events": [{"activityTaskFailedEventAttributes": {"failure": {"applicationFailureInfo": {
        "details": {"payloads": payloads}}}}}]}


PLANTED = {
    "failure details": failure([payload(json.dumps(CANARY).encode(), encoding=b"json/plain")]),
    "encoded attributes": {"events": [{"activityTaskFailedEventAttributes": {"failure": {
        "encodedAttributes": payload(json.dumps(CANARY).encode(), encoding=b"json/plain")}}}]},
    "heartbeat details": {"events": [{"activityTaskTimedOutEventAttributes": {"failure": {"timeoutFailureInfo": {
        "lastHeartbeatDetails": {"payloads": [payload(json.dumps(CANARY).encode(), encoding=b"json/plain")]}}}}}]},
    "memo": {"events": [{"workflowExecutionStartedEventAttributes": {"memo": {"fields": {
        "c": payload(json.dumps(CANARY).encode(), encoding=b"json/plain")}}}}]},
    "a payload without metadata": failure([{"data": base64.b64encode(json.dumps(CANARY).encode()).decode()}]),
    "payload metadata bytes": failure([payload(b"null", custom=CANARY.encode())]),
}


@pytest.mark.parametrize("where", PLANTED)
def test_a_canary_planted_anywhere_a_history_stores_bytes_is_found(where):
    assert CANARY in readable(json.dumps(PLANTED[where]))


def test_an_escaped_stack_frame_reads_as_written():
    text = json.dumps({"failure": {"stackTrace": '  File "/somewhere/a.py", line 3'}})
    assert 'File "' not in text  # the raw JSON escapes it
    assert 'File "' in readable(text)


def test_an_escaped_stack_frame_inside_a_json_payload_reads_as_written():
    frame = '  File "/somewhere/a.py", line 3'
    planted = failure([payload(json.dumps(frame).encode(), encoding=b"json/plain")])
    assert 'File "' in readable(json.dumps(planted))
    nested = failure([payload(json.dumps({"inner": [frame]}).encode(), encoding=b"json/plain")])
    assert 'File "' in readable(json.dumps(nested))
