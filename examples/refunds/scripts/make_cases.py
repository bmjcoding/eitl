"""Generate the 50 fake cases, the answer key and golden membership.

Deterministic (fixed seed); rerunning reproduces the committed files. Every
name, address and account is fake. Two strata of 25: EU subscriptions and US
hardware. The answer key is the experts' view: it matches the shipped rules
except for hardware not-as-described claims outside the return window, which
experts send to manual review and the rules deny. Those cases are the material
for a first ruling.

Usage: python scripts/make_cases.py
"""

import json
import random
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(1, str(ROOT.parents[1] / "src"))

from eitl.canonical import digest  # noqa: E402
from refunds.policy import decide, load_rules  # noqa: E402

MESSAGES = {
    "defective": [
        "The device stopped working after two days.",
        "It arrived broken and the screen is cracked.",
        "The unit is faulty and won't turn on.",
    ],
    "not_as_described": [
        "This is not as described on the product page.",
        "I received the wrong item, a different model.",
        "The plan is different from what the website promised.",
    ],
    "changed_mind": [
        "I changed my mind and would like my money back.",
        "I no longer need this, please refund.",
        "I don't need the subscription anymore.",
    ],
    "fraud_claim": [
        "I didn't authorize this charge, it was not me.",
        "This looks like fraud on my card.",
    ],
    "unclear": [
        "Please call me about my order.",
        "Refund.",
    ],
}
STRATA = (("EU", "subscription"), ("US", "hardware"))


def make(rng, number, region, product, category, *, amount=None, days=None, status=None):
    caps = {"EU": 50000, "US": 75000}
    windows = {"subscription": 14, "hardware": 30}
    return {
        "case_id": f"case_{number:03d}",
        "region": region,
        "product": product,
        "account_status": status or ("closed" if rng.random() < 0.08 else "open"),
        "amount_cents": amount if amount is not None else rng.randrange(500, caps[region] - 500, 100),
        "days_since_purchase": days if days is not None else rng.randrange(0, windows[product]),
        "customer_name": f"Test Customer {number:03d}",
        "customer_email": f"customer{number:03d}@example.test",
        "account_id": f"acct_{number:04d}",
        "message": rng.choice(MESSAGES[category]),
    }


def main():
    rng = random.Random(20261028)
    rules = load_rules((ROOT / "rules/refunds.toml").read_text())
    cases, categories = [], []
    number = 1
    for region, product in STRATA:
        planned = (["defective"] * 6 + ["not_as_described"] * 5 + ["changed_mind"] * 6
                   + ["fraud_claim"] * 3 + ["unclear"] * 2)
        rng.shuffle(planned)
        specials = [
            dict(category="changed_mind", amount=rules.caps[region] + 2500),       # over cap
            dict(category="changed_mind", days=rules.windows[product] + 9),         # late
        ]
        if product == "hardware":
            # Late not-as-described claims: where experts and the rules disagree.
            specials.append(dict(category="not_as_described", days=41))
            specials.append(dict(category="not_as_described", days=37))
            specials.append(dict(category="not_as_described", days=55))
            planned = planned[:20]
        else:
            specials.append(dict(category="defective", status="closed"))
            specials.append(dict(category="defective", days=40))
            specials.append(dict(category="not_as_described", days=20))
            planned = planned[:20]
        for category in planned:
            cases.append(make(rng, number, region, product, category))
            categories.append(category)
            number += 1
        for special in specials:
            category = special.pop("category")
            cases.append(make(rng, number, region, product, category, **special))
            categories.append(category)
            number += 1
    assert len(cases) == 50

    answer_key = []
    for case, category in zip(cases, categories, strict=True):
        outcome = decide(case, rules, category)
        expected = {"decision": outcome["decision"], "reason_code": outcome["reason_code"]}
        if (case["product"] == "hardware" and category == "not_as_described"
                and case["days_since_purchase"] > rules.windows["hardware"]
                and case["account_status"] == "open"
                and case["amount_cents"] <= rules.caps[case["region"]]):
            expected = {"decision": "manual_review", "reason_code": "NEEDS_REVIEW"}
        answer_key.append({
            "case_id": case["case_id"],
            "rev_id": f"rev_{case['case_id']}_1",
            "content_hash": digest(expected),
            "expected": expected,
        })

    (ROOT / "cases/cases.jsonl").write_text(
        "".join(json.dumps(c, sort_keys=True) + "\n" for c in cases))
    (ROOT / "expected/answer_key.jsonl").write_text(
        "".join(json.dumps(a, sort_keys=True) + "\n" for a in answer_key))
    lines = [
        "# Golden membership: references only, never values.",
        "# Founding adoption (three signatures including the expert lead) comes with",
        "# golden governance; until then this set is unadopted.",
        "version = 0",
        'status = "unadopted"',
        "",
    ]
    for case in cases:
        lines += [
            "[[cases]]",
            f'case_id = "{case["case_id"]}"',
            f'strata = {{ region = "{case["region"]}", product = "{case["product"]}" }}',
            f'policy_stamp = "{rules.policy_version}"',
            "stale = false",
            'origin = "founding"',
            "",
        ]
    (ROOT / "config/eitl/golden.toml").write_text("\n".join(lines))


if __name__ == "__main__":
    main()
