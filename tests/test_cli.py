import subprocess
import sys
import unittest
from pathlib import Path

FIXTURES = Path(__file__).parent / "fixtures"
REPO_ROOT = Path(__file__).parent.parent


def run_cli(fixture_name: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "witness", "verify", str(FIXTURES / fixture_name)],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )


class TestCli(unittest.TestCase):
    def test_verified_exits_zero(self):
        result = run_cli("verified_split_payment.dfy")
        self.assertEqual(result.returncode, 0)
        self.assertIn("VERIFIED", result.stdout)

    def test_refuted_exits_one_with_concrete_counterexample(self):
        result = run_cli("refuted_drops_remainder.dfy")
        self.assertEqual(result.returncode, 1)
        self.assertIn("REFUTED", result.stdout)
        self.assertIn("SplitPayment(", result.stdout)
        self.assertIn("SumSeq(shares) == totalCents", result.stdout)

    def test_unknown_exits_two_without_claiming_a_bug(self):
        result = run_cli("unknown_naive.dfy")
        self.assertEqual(result.returncode, 2)
        self.assertIn("UNKNOWN", result.stdout)
        self.assertIn("not a bug", result.stdout)

    def test_exit_codes_are_distinguishable_for_ci(self):
        """The whole point of the exit-code convention: a CI script must be
        able to tell these three states apart from $? alone."""
        codes = {run_cli(f).returncode for f in (
            "verified_split_payment.dfy", "refuted_drops_remainder.dfy", "unknown_naive.dfy",
        )}
        self.assertEqual(codes, {0, 1, 2})


if __name__ == "__main__":
    unittest.main()
