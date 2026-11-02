"""The refunds target's side of the conformance kit."""

import os
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .plugin import RefundsPlugin
from .policy import SENSITIVE_FIELDS

TARGET = Path(__file__).resolve().parents[1]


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

    @contextmanager
    def source_variant(self, kind: str, canary: str):
        """An isolated copy of the target's source prepared as `kind`, and a callable
        that builds the real plugin over it through its normal ingestion. The
        protected text (a valid prompt followed by the canary) lives outside the
        copy; each link variant points the prompt at it."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "target"
            shutil.copytree(TARGET, target, ignore=shutil.ignore_patterns("tests", "__pycache__"))
            prompt = target / "prompts/classify.md"
            protected = root / "protected-export.txt"
            protected.write_text(prompt.read_text() + f"\n{canary}\n")
            path = target
            if kind == "file_symlink":
                prompt.unlink()
                prompt.symlink_to(protected)
            elif kind == "parent_symlink":
                elsewhere = root / "prompts-elsewhere"
                (target / "prompts").rename(elsewhere)
                (elsewhere / "classify.md").write_text(protected.read_text())
                (target / "prompts").symlink_to(elsewhere, target_is_directory=True)
            elif kind == "root_symlink":
                (target / "prompts/classify.md").write_text(protected.read_text())  # the alias is the attack
                path = root / "alias"
                path.symlink_to(target, target_is_directory=True)
            elif kind == "hard_link":
                prompt.unlink()
                os.link(protected, prompt)
            elif kind != "regular":
                raise ValueError(f"unknown source variant {kind}")
            # The same plugin as the one under test, over this source: built the way
            # production builds it, with its executor, execution configuration and model.
            model = self.plugin._provider
            yield lambda: RefundsPlugin(path, root / "plugin.sqlite3", identities=self.plugin._identities,
                                        executor=self.plugin._executor, execution=self.plugin._config,
                                        provider=model["provider"], model=model["model"],
                                        seed=model.get("seed"), clock=self.plugin._clock,
                                        grant_ttl=self.plugin._grant_ttl)

    def sinks(self):
        return {}  # the plugin writes only to Python logging
