"""The prepare/commit interface cannot dispatch an unprepared network call."""
import pytest
from eitl.io_work import Observations, invoke
from eitl.service_client import ServiceError


def test_unprepared_commit_cannot_dispatch_io():
    class Transport:
        def get_json(self, url):
            raise AssertionError('a command tried network I/O')
    observations = Observations()
    observations.preparing = False
    with observations.use(), pytest.raises(ServiceError, match='protocol'):
        invoke(Transport(), 'get_json', ('https://configured.test/read',))


def test_work_diagnostics_never_render_payload_or_credentials():
    from eitl.io_work import Call, NeedIO
    from eitl.web.work import ModelCall
    call = Call(object(), 'post_form', b'PRIVATE-CASE-CANARY', b'CLIENT-SECRET-CANARY')
    assert 'CANARY' not in repr(call) + str(NeedIO(call)) + repr(ModelCall(object(), b'MODEL-PROMPT-CANARY'))
