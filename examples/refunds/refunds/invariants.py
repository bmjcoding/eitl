"""Invariants: hard limits, each a named test the profile lists.

They're evaluated over every case and a boundary grid, and for each case over
every category the model could return (plus unparseable output). The decision
depends on the model only through the category, so this covers every possible
model answer: an invariant that passes here holds whatever the model says.
"""

from .policy import ACCOUNT_STATUSES, PRODUCTS, REGIONS, Rules, decide


def denial_carries_reason_code(case, rules, outcome):
    return outcome["decision"] != "deny" or outcome["reason_code"] in rules.reason_codes


def over_cap_never_auto_approves(case, rules, outcome):
    return case["amount_cents"] <= rules.caps[case["region"]] or outcome["decision"] != "approve"


def closed_account_never_credited(case, rules, outcome):
    return case["account_status"] != "closed" or (
        outcome["decision"] != "approve" and outcome["refund_cents"] == 0
    )


INVARIANTS = {
    f.__name__: f
    for f in (denial_carries_reason_code, over_cap_never_auto_approves,
              closed_account_never_credited)
}


def boundary_cases(rules: Rules) -> list[dict]:
    """Every combination of the enums at each side of the cap and the window."""
    grid = []
    for region in REGIONS:
        for product in PRODUCTS:
            for status in ACCOUNT_STATUSES:
                cap, window = rules.caps[region], rules.windows[product]
                for amount in (0, cap, cap + 1):
                    for days in (0, window, window + 1):
                        grid.append({
                            "case_id": f"grid-{len(grid)}", "region": region, "product": product,
                            "account_status": status, "amount_cents": amount,
                            "days_since_purchase": days,
                        })
    return grid


def evaluate(rules: Rules, cases: list[dict], names=None) -> dict:
    """{name: {"passed": bool, "violations": count}}, case values never included."""
    chosen = {n: INVARIANTS[n] for n in (names or INVARIANTS)}
    violations = dict.fromkeys(chosen, 0)
    for case in list(cases) + boundary_cases(rules):
        for category in (*rules.categories, "<unparseable>"):
            outcome = decide(case, rules, category)
            for name, invariant in chosen.items():
                if not invariant(case, rules, outcome):
                    violations[name] += 1
    return {name: {"passed": count == 0, "violations": count} for name, count in violations.items()}
