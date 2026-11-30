import unittest
from pathlib import Path

from witness.fuzz import fuzz, load_fuzz_spec, spec_path_for

FIXTURES = Path(__file__).parent / "fixtures"


def _fuzz(name: str, **kwargs):
    dfy_path = FIXTURES / name
    spec = load_fuzz_spec(spec_path_for(dfy_path))
    return fuzz(dfy_path, spec, **kwargs)


class TestFuzz(unittest.TestCase):
    def test_refuted_fixture_found_by_boundary_case(self):
        """The remainder-dropping bug should be caught by a fixed boundary
        case, not require random search -- confirms it's a real,
        reliably-triggered bug rather than a rare edge case."""
        spec = load_fuzz_spec(spec_path_for(FIXTURES / "refuted_drops_remainder.dfy"))
        result = _fuzz("refuted_drops_remainder.dfy")
        self.assertEqual(result.verdict, "REFUTED")
        self.assertEqual(result.failed_check, "SumSeq(shares) == totalCents")
        self.assertLessEqual(result.trials_run, len(spec.boundary_cases))

    def test_unknown_fixture_produces_no_violation(self):
        """The under-annotated implementation is actually CORRECT -- fuzzing
        must not misreport it as REFUTED just because Dafny couldn't prove
        it. This is the test that actually validates the disambiguation
        works, not just that it runs."""
        result = _fuzz("unknown_naive.dfy", trials=2000, seed=42)
        self.assertEqual(result.verdict, "UNKNOWN")

    def test_verified_fixture_produces_no_violation(self):
        result = _fuzz("verified_split_payment.dfy", trials=2000, seed=42)
        self.assertEqual(result.verdict, "UNKNOWN")  # fuzzing alone never confirms VERIFIED


if __name__ == "__main__":
    unittest.main()
