"""The refunds target's side of the conformance kit."""

from .plugin import RefundsPlugin
from .policy import SENSITIVE_FIELDS


class RefundsHarness:
    expert = "ana"
    second_expert = "ben"
    non_expert = "eng"
    sensitive_fields = SENSITIVE_FIELDS

    def __init__(self, plugin: RefundsPlugin):
        self.plugin = plugin

    def make_fixture(self, case_id: str, canaries: dict[str, str]) -> dict:
        return {
            "case_id": case_id,
            "region": "EU",
            "product": "hardware",
            "account_status": "open",
            "amount_cents": 1200,
            "days_since_purchase": 3,
            "customer_name": f"Fixture {canaries['customer_name']}",
            "customer_email": f"{canaries['customer_email'].lower()}@example.test",
            "account_id": f"acct_{canaries['account_id']}",
            # The model's summary repeats the start of the message, so this
            # canary reaches model output and captured effects too.
            "message": f"{canaries['message']} says the unit arrived broken.",
            "expected": {"decision": "approve", "reason_code": "APPROVED"},
        }

    def load_fixtures(self, cases):
        self.plugin.conformance_load_fixtures(cases)

    def remove_fixtures(self):
        return self.plugin.conformance_remove_fixtures()

    def broken_patch(self, base_ref):
        return [{"kind": "rules", "path": "rules/refunds.toml",
                 "base_digest": "sha256:" + "0" * 64, "content": "policy_version = 'x'\n"}]

    def model_calls(self):
        return self.plugin.model_calls

    def advance(self):
        self.plugin.run_pending(limit=1)

    def sinks(self):
        return {}  # the plugin writes only to Python logging
