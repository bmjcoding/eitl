"""One case attempt, run inside the sandbox from the staged tree.

Usage (from the attempt's workspace): python -I inputs/refunds/attempt.py
Imports only the staged, checked code next to this file. Reads frozen inputs,
writes the decision and model usage to out/, and writes refunds to outbox/, the
isolated evaluation resource standing in for the payments system. The executor
captures everything written.
"""

import json
import sys
from pathlib import Path

STAGED = Path(__file__).resolve().parents[1]


def main() -> int:
    sys.path[:0] = [str(STAGED), str(STAGED / "vendor")]
    from refunds.agent import handle
    from refunds.fake_model import PROVIDERS
    from refunds.policy import load_rules, validate_case

    run = json.loads((STAGED / "run.json").read_text("utf-8"))
    case = validate_case(json.loads((STAGED / "case.json").read_text("utf-8")))
    rules = load_rules((STAGED / "rules.toml").read_text("utf-8"))
    template = (STAGED / "prompt.md").read_text("utf-8")
    provider = PROVIDERS[run["provider"]](run.get("draw", ""))

    outcome, usage, effects = handle(case, rules, template, provider, run["model"])

    Path("out").mkdir()
    Path("out/decision.json").write_text(json.dumps(outcome, sort_keys=True), "utf-8")
    Path("out/model_calls.json").write_text(json.dumps(usage, sort_keys=True), "utf-8")
    if effects:
        Path("outbox").mkdir()
        Path("outbox/refunds.jsonl").write_text(
            "".join(json.dumps(e, sort_keys=True) + "\n" for e in effects), "utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
