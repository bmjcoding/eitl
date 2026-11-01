"""The ruling lifecycle, loaded from the normative lifecycle.yaml.

The file is the test oracle: a transition is legal only if it appears there.
It is read with a strict loader for exactly the shape the spec uses (state,
then indented "target: guard" lines, or "state: terminal"). Anything else,
including duplicate keys that a general YAML parser would silently merge, is
refused, so the file can't mean something different from what it shows.
"""

import re
from dataclasses import dataclass
from importlib import resources

from .canonical import digest_bytes

_STATE = re.compile(r"^([a-z_]+):(?: (\S.*))?$")
_EDGE = re.compile(r"^  ([a-z_]+): (\S.*)$")


class LifecycleError(ValueError):
    """The lifecycle file is malformed."""


class IllegalTransition(Exception):
    """A transition that lifecycle.yaml does not contain."""


@dataclass(frozen=True)
class Lifecycle:
    states: tuple[str, ...]
    terminal: frozenset[str]
    edges: dict[tuple[str, str], str]  # (from, to) -> guard text
    digest: str

    def allows(self, from_state: str, to_state: str) -> bool:
        return (from_state, to_state) in self.edges

    def require(self, from_state: str, to_state: str) -> str:
        if not self.allows(from_state, to_state):
            raise IllegalTransition(f"{from_state} -> {to_state} is not in lifecycle.yaml")
        return self.edges[(from_state, to_state)]


def parse(text: str) -> Lifecycle:
    states: list[str] = []
    terminal: set[str] = set()
    edges: dict[tuple[str, str], str] = {}
    current = None
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        if "#" in line or "\t" in line:
            raise LifecycleError(f"line {number}: inline comments and tabs are not allowed")
        if match := _STATE.match(line):
            name, value = match.groups()
            if name in states:
                raise LifecycleError(f"line {number}: duplicate state {name}")
            states.append(name)
            if value is None:
                current = name
            elif value == "terminal":
                terminal.add(name)
                current = None
            else:
                raise LifecycleError(f"line {number}: a state is a mapping or 'terminal'")
        elif match := _EDGE.match(line):
            if current is None:
                raise LifecycleError(f"line {number}: transition outside a non-terminal state")
            target, guard = match.groups()
            if (current, target) in edges:
                raise LifecycleError(f"line {number}: duplicate transition {current} -> {target}")
            edges[(current, target)] = guard
        else:
            raise LifecycleError(f"line {number}: unrecognised line")
    for source, target in edges:
        if target not in states:
            raise LifecycleError(f"{source} -> {target}: unknown target state")
    for name in states:
        if name not in terminal and not any(source == name for source, _ in edges):
            raise LifecycleError(f"{name}: non-terminal state with no transitions")
    if "draft" not in states:
        raise LifecycleError("the initial state 'draft' is missing")
    return Lifecycle(tuple(states), frozenset(terminal), edges, digest_bytes(text.encode()))


def load() -> Lifecycle:
    """The packaged, normative lifecycle."""
    return parse(resources.files(__package__).joinpath("lifecycle.yaml").read_text("utf-8"))
