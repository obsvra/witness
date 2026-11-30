"""Proves the fuzz harness / CLI actually generalize, rather than just
asserting it in a docstring. ApplyFeeCapped is deliberately unlike
SplitPayment: different return type (plain nat, not seq<nat>), different
postcondition shapes (inequalities and a conditional implication, not a
sum and a pairwise forall), no loop or recursion. witness/fuzz.py and
witness/cli.py needed zero code changes to handle it.
"""

import subprocess
import sys
import unittest
from pathlib import Path

from witness.fuzz import fuzz, load_fuzz_spec, spec_path_for

REPO_ROOT = Path(__file__).parent.parent
FIXTURES = Path(__file__).parent / "fixtures"


def run_cli(dfy_path: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "witness", "verify", str(dfy_path)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )


class TestGeneralization(unittest.TestCase):
    def test_verified_second_function_exits_zero(self):
        result = run_cli(REPO_ROOT / "src" / "apply_fee_capped.dfy")
        self.assertEqual(result.returncode, 0)
        self.assertIn("VERIFIED", result.stdout)

    def test_refuted_second_function_exits_one_with_correct_witness(self):
        result = run_cli(FIXTURES / "refuted_fee_uncapped.dfy")
        self.assertEqual(result.returncode, 1)
        self.assertIn("actualFee <= maxFeeCents", result.stdout)

    def test_fuzz_engine_directly_on_second_function(self):
        dfy_path = FIXTURES / "refuted_fee_uncapped.dfy"
        spec = load_fuzz_spec(spec_path_for(dfy_path))
        result = fuzz(dfy_path, spec)
        self.assertEqual(result.verdict, "REFUTED")
        self.assertEqual(result.failed_check, "actualFee <= maxFeeCents")
        # Output is a plain int here, not a list -- confirms _to_plain's
        # fallback path for non-sequence return types actually works.
        self.assertIsInstance(result.witness_output, int)


if __name__ == "__main__":
    unittest.main()
