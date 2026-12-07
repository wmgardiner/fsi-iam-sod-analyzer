"""Unit tests for FSI IAM SoD Analyzer."""

import json
from pathlib import Path
import unittest

from sod_analyzer.cli import format_markdown
from sod_analyzer.engine import SodAnalyzer

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


class TestSodAnalyzer(unittest.TestCase):
    def test_sample_bindings_detects_toxic_combinations(self) -> None:
        data = json.loads((EXAMPLES_DIR / "sample_bindings.json").read_text(encoding="utf-8"))
        violations = SodAnalyzer().analyze(data["bindings"])
        found = {(v.principal, v.rule_id) for v in violations}
        self.assertEqual(
            found,
            {
                ("user:alice@bank.example", "SOD-PAY-001"),
                ("serviceAccount:kms-ops@bank.iam.gserviceaccount.com", "SOD-KMS-001"),
            },
        )

    def test_clean_bindings_return_zero_violations(self) -> None:
        bindings = [
            {"role": "roles/payments.initiator", "members": ["user:bob@bank.example"]},
            {"role": "roles/payments.approver", "members": ["user:carol@bank.example"]},
        ]
        violations = SodAnalyzer().analyze(bindings)
        self.assertEqual(violations, [])
        self.assertIn("No Segregation of Duties violations", format_markdown(violations))


    def test_breakglass_key_and_orgpolicy_conflict(self) -> None:
        bindings = [
            {"role": "roles/iam.serviceAccountKeyAdmin", "members": ["user:ops@bank.example"]},
            {"role": "roles/orgpolicy.policyAdmin", "members": ["user:ops@bank.example"]},
        ]
        violations = SodAnalyzer().analyze(bindings)
        self.assertEqual([v.rule_id for v in violations], ["SOD-BG-001"])


if __name__ == "__main__":
    unittest.main()
