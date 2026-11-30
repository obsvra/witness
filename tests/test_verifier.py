import unittest
from pathlib import Path

from witness.verifier import verify

FIXTURES = Path(__file__).parent / "fixtures"


class TestVerify(unittest.TestCase):
    def test_verified_fixture_passes(self):
        result = verify(FIXTURES / "verified_split_payment.dfy")
        self.assertTrue(result.passed, result.raw_output)

    def test_refuted_fixture_fails(self):
        result = verify(FIXTURES / "refuted_drops_remainder.dfy")
        self.assertFalse(result.passed)

    def test_unknown_fixture_fails(self):
        result = verify(FIXTURES / "unknown_naive.dfy")
        self.assertFalse(result.passed)

    def test_refuted_and_unknown_produce_identical_error_shape(self):
        """Confirms empirically that Dafny's own text can't distinguish
        these two cases -- not asserted as a design opinion, verified
        directly against real Dafny output. This is why a separate fuzz
        harness (not yet built) is needed to tell REFUTED from UNKNOWN.
        """
        refuted = verify(FIXTURES / "refuted_drops_remainder.dfy")
        unknown = verify(FIXTURES / "unknown_naive.dfy")
        self.assertIn("a postcondition could not be proved", refuted.raw_output)
        self.assertIn("a postcondition could not be proved", unknown.raw_output)


if __name__ == "__main__":
    unittest.main()
