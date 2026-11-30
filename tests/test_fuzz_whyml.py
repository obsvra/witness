"""Real toolchain calls (`why3 prove`/`why3 execute`), same convention as
tests/test_fuzz.py's Dafny-side equivalent -- no reason to mock a local,
deterministic CLI tool. Fixtures mirror the Dafny track's naming
(refuted_fee_uncapped / verified_*) for the same underlying bug shape."""

import shutil
import unittest
from pathlib import Path

from witness.fuzz import ArgDomain
from witness.fuzz_whyml import WhyMLFuzzSpec, fuzz_whyml

_HAS_WHY3 = shutil.which("why3") is not None

FIXTURES = Path(__file__).parent / "fixtures"

FEE_CAP_SPEC = WhyMLFuzzSpec(
    target="fee_cap",
    return_name="result",
    args=[ArgDomain(name="requested", min=0, max=1000), ArgDomain(name="cap", min=0, max=1000)],
    boundary_cases=[(0, 0), (100, 0), (0, 100), (1000, 1000)],
)


@unittest.skipUnless(_HAS_WHY3, "Why3 toolchain not installed")
class TestFuzzWhyML(unittest.TestCase):
    def test_refuted_fixture_found_by_boundary_case(self):
        """The cap-ignoring bug should be caught by a fixed boundary case,
        not require random search -- confirms it's a real, reliably-
        triggered bug rather than a rare edge case, same standard as the
        Dafny-side equivalent test."""
        result = fuzz_whyml(FIXTURES / "refuted_fee_uncapped.mlw", FEE_CAP_SPEC, trials=200, seed=42)
        self.assertEqual(result.verdict, "REFUTED")
        self.assertEqual(result.witness_input, (100, 0))
        self.assertEqual(result.witness_output, "100")
        self.assertIn("result = cap", result.failed_check)
        self.assertLessEqual(result.trials_run, len(FEE_CAP_SPEC.boundary_cases))

    def test_verified_fixture_produces_no_violation(self):
        """The correct implementation must not be misreported as REFUTED
        just because check-ce or the prover couldn't confirm it -- this is
        the test that actually validates the disambiguation, not just
        that it runs."""
        result = fuzz_whyml(FIXTURES / "verified_fee_cap.mlw", FEE_CAP_SPEC, trials=200, seed=42)
        self.assertEqual(result.verdict, "UNKNOWN")  # fuzzing alone never confirms VERIFIED


if __name__ == "__main__":
    unittest.main()
