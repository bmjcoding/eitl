from pathlib import Path

import pytest

from eitl.execution import LocalExecutor
from eitl.identity import LocalIdentities
from refunds.plugin import RefundsPlugin

TARGET = Path(__file__).resolve().parents[1]
IDENTITIES = LocalIdentities({
    "ana": {"refunds": ["expert"]},
    "ben": {"refunds": ["expert"]},
    "lee": {"refunds": ["expert", "expert_lead"]},
    "eng": {"refunds": ["engineer"]},
})


@pytest.fixture
def make_plugin(tmp_path):
    def make(cls=RefundsPlugin, **kwargs):
        kwargs.setdefault("executor", LocalExecutor())
        return cls(TARGET, tmp_path / "plugin.sqlite3", identities=IDENTITIES, **kwargs)
    return make


@pytest.fixture
def plugin(make_plugin):
    return make_plugin()
