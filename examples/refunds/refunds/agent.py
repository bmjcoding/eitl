"""The agent: one model call to classify, then the rules decide."""

import json

from eitl.providers import ModelProvider, ModelRequest

from .policy import Rules, decide

SYSTEM = "You are a careful refunds classifier. Follow the instructions exactly."
OPEN, CLOSE = "<customer_message>", "</customer_message>"
MAX_SUMMARY = 200


def render_prompt(template: str, rules: Rules, message: str) -> str:
    # The customer's text can't close the data block and pose as instructions.
    fenced = message.replace(CLOSE, "[/customer_message]").replace(OPEN, "[customer_message]")
    return (template.replace("{{categories}}", ", ".join(rules.categories))
            .replace("{{message}}", fenced))


def parse_model_output(text: str, rules: Rules) -> tuple[str, str]:
    """Strict: anything but the expected JSON is 'unclear', which goes to a person."""
    try:
        data = json.loads(text)
    except ValueError:
        return "unclear", ""
    if not isinstance(data, dict):
        return "unclear", ""
    category = data.get("category")
    summary = data.get("summary")
    if category not in rules.categories:
        category = "unclear"
    if not isinstance(summary, str):
        summary = ""
    return category, summary[:MAX_SUMMARY]


def handle(case: dict, rules: Rules, template: str, provider: ModelProvider, model: str):
    """Decide one case. Returns (decision, model usage records, refund effects)."""
    response = provider.complete(ModelRequest(
        model=model, system=SYSTEM, prompt=render_prompt(template, rules, case["message"]),
        metadata={"case_id": case["case_id"]},
    ))
    category, summary = parse_model_output(response.text, rules)
    outcome = decide(case, rules, category)
    outcome["explanation"] = f"Rule {outcome['rule_id']} applied. {summary}".strip()
    effects = []
    if outcome["decision"] == "approve":
        effects.append({"action": "issue_refund", "account_id": case["account_id"],
                        "amount_cents": outcome["refund_cents"]})
    return outcome, [response.usage_record()], effects
