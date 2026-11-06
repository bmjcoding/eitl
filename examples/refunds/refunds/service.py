"""Trusted refunds JSON vocabulary. Operator composition owns the plugin factory."""

from eitl.remote_contract import (Contract, COUNT, D, EXECUTION, EXECUTOR, N, SHORT, choices, obj)


def contract():
    view = {"case_id": N, "region": choices("EU", "US"), "product": choices("subscription", "hardware"),
            "account_status": choices("open", "closed"), "amount_cents": COUNT, "days_since_purchase": COUNT}
    paths = ("rules/refunds.toml", "prompts/classify.md")
    return Contract(view=obj(view), full_case=obj(view | {k: ("text", 8000) for k in (
        "customer_name", "customer_email", "account_id", "message")}),
        graded={"decision": choices("approve", "deny", "manual_review"), "reason_code": choices(
            "ACCOUNT_CLOSED", "OVER_CAP", "FRAUD_REVIEW", "NEEDS_REVIEW", "OUTSIDE_WINDOW", "APPROVED")},
        patch_paths=paths + ("refunds/agent.py", "refunds/fake_model.py", "refunds/policy.py"),
        artifact_paths=paths, profile="refunds",
        execution=obj({"tree": D, "runtime": EXECUTOR, "config": EXECUTION,
            "model": obj({"provider": SHORT, "model": SHORT}, {"seed": COUNT})}))
