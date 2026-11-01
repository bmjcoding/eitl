"""Case schema, the rules file, and the deterministic decision."""

import tomllib
from dataclasses import dataclass

REGIONS = ("EU", "US")
PRODUCTS = ("subscription", "hardware")
ACCOUNT_STATUSES = ("open", "closed")
DECISIONS = ("approve", "deny", "manual_review")
FACTS = ("region", "product", "account_status", "over_cap", "outside_window", "category")

# Shown in redacted views: enums and integers only, so they can't carry free text.
PUBLIC_FIELDS = ("case_id", "region", "product", "account_status", "amount_cents",
                 "days_since_purchase")
# Never shown outside the plugin except through a case grant.
SENSITIVE_FIELDS = ("customer_name", "customer_email", "account_id", "message")
MAX_TEXT = 2000


class CaseError(ValueError):
    pass


class RulesError(ValueError):
    pass


def validate_case(case: dict) -> dict:
    if not isinstance(case, dict) or set(case) != set(PUBLIC_FIELDS + SENSITIVE_FIELDS):
        raise CaseError("case fields do not match the schema")
    if not isinstance(case["case_id"], str) or not case["case_id"]:
        raise CaseError("case_id must be a non-empty string")
    for name, allowed in (("region", REGIONS), ("product", PRODUCTS),
                          ("account_status", ACCOUNT_STATUSES)):
        if case[name] not in allowed:
            raise CaseError(f"{name} is not one of {allowed}")
    for name in ("amount_cents", "days_since_purchase"):
        value = case[name]
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= 10**9:
            raise CaseError(f"{name} must be a non-negative integer")
    for name in SENSITIVE_FIELDS:
        if not isinstance(case[name], str) or len(case[name]) > MAX_TEXT:
            raise CaseError(f"{name} must be text up to {MAX_TEXT} characters")
    return case


@dataclass(frozen=True)
class Rule:
    id: str
    when: dict
    decision: str
    reason_code: str


@dataclass(frozen=True)
class Rules:
    policy_version: str
    categories: tuple[str, ...]
    reason_codes: tuple[str, ...]
    caps: dict
    windows: dict
    rules: tuple[Rule, ...]
    default: Rule


def _rule(raw, reason_codes, categories, default=False) -> Rule:
    expected = {"decision", "reason_code"} | (set() if default else {"id", "when"})
    if not isinstance(raw, dict) or set(raw) != expected:
        raise RulesError("a rule has id, when, decision and reason_code")
    if raw["decision"] not in DECISIONS:
        raise RulesError(f"unknown decision {raw['decision']!r}")
    if raw["reason_code"] not in reason_codes:
        raise RulesError(f"unknown reason code {raw['reason_code']!r}")
    when = {} if default else raw["when"]
    if not isinstance(when, dict) or not set(when) <= set(FACTS) or (not default and not when):
        raise RulesError("a rule's conditions use known facts and are not empty")
    if "category" in when and when["category"] not in categories:
        raise RulesError(f"unknown category {when['category']!r}")
    return Rule("default" if default else raw["id"], when, raw["decision"], raw["reason_code"])


def load_rules(text: str) -> Rules:
    try:
        raw = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise RulesError(f"rules file does not parse: {exc}") from None
    keys = {"policy_version", "categories", "reason_codes", "caps", "windows", "rule", "default"}
    if set(raw) != keys:
        raise RulesError(f"rules file needs exactly {sorted(keys)}")
    categories, reason_codes = tuple(raw["categories"]), tuple(raw["reason_codes"])
    if "unclear" not in categories:
        raise RulesError("categories must include 'unclear' for unparseable model output")
    if not all(isinstance(c, str) and c for c in reason_codes):
        raise RulesError("reason codes are non-empty strings")
    for name, keys_needed in (("caps", REGIONS), ("windows", PRODUCTS)):
        table = raw[name]
        if set(table) != set(keys_needed) or not all(
            isinstance(v, int) and not isinstance(v, bool) and v >= 0 for v in table.values()
        ):
            raise RulesError(f"{name} needs a non-negative integer for each of {keys_needed}")
    rules = tuple(_rule(r, reason_codes, categories) for r in raw["rule"])
    if len({r.id for r in rules}) != len(rules):
        raise RulesError("rule ids are unique")
    return Rules(raw["policy_version"], categories, reason_codes, dict(raw["caps"]),
                 dict(raw["windows"]), rules, _rule(raw["default"], reason_codes, categories, True))


def facts(case: dict, rules: Rules, category: str) -> dict:
    return {
        "region": case["region"],
        "product": case["product"],
        "account_status": case["account_status"],
        "over_cap": case["amount_cents"] > rules.caps[case["region"]],
        "outside_window": case["days_since_purchase"] > rules.windows[case["product"]],
        "category": category if category in rules.categories else "unclear",
    }


def decide(case: dict, rules: Rules, category: str) -> dict:
    known = facts(case, rules, category)
    rule = next(
        (r for r in rules.rules if all(known[k] == v for k, v in r.when.items())), rules.default
    )
    return {
        "decision": rule.decision,
        "reason_code": rule.reason_code,
        "refund_cents": case["amount_cents"] if rule.decision == "approve" else 0,
        "rule_id": rule.id,
        "category": known["category"],
    }
