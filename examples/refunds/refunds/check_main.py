"""The target's check, run inside the sandbox from the staged candidate tree.

Usage (from the check's workspace): python -I inputs/refunds/check_main.py
Runs the fast tests and every invariant using the candidate's own code, and
makes no model call. Cases arrive with public fields only.
"""

import json
import sys
from pathlib import Path

STAGED = Path(__file__).resolve().parents[1]
PLACEHOLDERS = ("{{categories}}", "{{message}}", "<customer_message>", "</customer_message>")


def main() -> int:
    sys.path[:0] = [str(STAGED), str(STAGED / "vendor")]
    from refunds import invariants
    from refunds.policy import RulesError, load_rules

    fast, results = {}, {}
    try:
        rules = load_rules((STAGED / "rules.toml").read_text("utf-8"))
        fast["rules_file_valid"] = True
    except (RulesError, UnicodeDecodeError):
        rules, fast["rules_file_valid"] = None, False
    prompt = (STAGED / "prompt.md").read_text("utf-8", errors="replace")
    fast["prompt_has_placeholders"] = all(marker in prompt for marker in PLACEHOLDERS)
    if rules is not None:
        results = invariants.evaluate(rules, json.loads((STAGED / "cases.json").read_text("utf-8")))

    Path("out").mkdir()
    Path("out/check.json").write_text(json.dumps({"fast_tests": fast, "invariants": results}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
