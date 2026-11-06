"""Narrow binding of the existing operator-owned reference deploy capability.

Only active/receipt/deploy; no installation, worker registration, reports or runtime
admission. This switches the reference coordinator, not a hosted application.
"""

from eitl.remote import rpc
from eitl.remote_contract import KEY, N, S, D, choices, maybe, obj
from eitl.service_client import Operation, ServiceError
from eitl.plugin import PluginRefused

INPUTS = {
    "active": obj({"profile": N}),
    "receipt": obj({"command": KEY}),
    "deploy": obj(
        {"command": KEY, "request": obj({"profile": N, "from_build": S, "to_build": S, "ruleset": D})}
    ),
}
OUTPUTS = {
    "active": obj({"build": S, "ruleset": D, "held_by": maybe(KEY)}),
    "receipt": maybe(obj({"status": choices("draining", "switched", "blocked", "released"), "build": S})),
    "deploy": obj({"status": choices("switched", "blocked", "released"), "build": S}),
}


def coordinator_bindings():
    return {
        "coordinator." + k: Operation("POST", "/intranet/coordinator/coordinator/v1/" + k) for k in INPUTS
    }


def proxy_operations():
    return [
        {
            "id": k,
            "method": "POST",
            "path": "/coordinator/v1/" + k,
            "body": {
                "fields": ["schema", "actor", "request_id", *v[1]],
                "required": ["schema", "actor", "request_id", *v[1]],
                "values": {},
                "prefixes": {},
            },
        }
        for k, v in INPUTS.items()
    ]


class RemoteCoordinator:
    def __init__(self, client, *, actor):
        self.client, self.actor = client, actor

    def _call(self, op, args):
        try:
            return rpc(self.client, "coordinator." + op, self.actor, args, OUTPUTS[op])
        except PluginRefused:
            # A later refusal cannot disprove an earlier lost same-key switch.
            raise ServiceError() from None

    def active(self, profile):
        return self._call("active", {"profile": profile})

    def receipt(self, command):
        return self._call("receipt", {"command": command})

    def deploy(self, command, request, *, heartbeat=lambda: None):
        heartbeat()
        result = self._call("deploy", {"command": command, "request": request})
        heartbeat()
        return result
