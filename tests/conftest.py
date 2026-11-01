import pytest

from helpers import SwitchGate, new_register


@pytest.fixture
def gate():
    return SwitchGate()


@pytest.fixture
def reg(gate):
    register = new_register(gate=gate)
    yield register
    register.close()
