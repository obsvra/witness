import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from witness.confirm import ConfirmationResult, Decision
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.lock import lock_spec, lower_to_dafny, lower_to_whyml, write_locked_spec

SPEC = DraftSpec(
    method_name="SplitPayment",
    parameters=[{"name": "totalCents", "type": "nat"}, {"name": "numRecipients", "type": "nat"}],
    return_name="shares",
    return_type="seq<nat>",
    requires=["numRecipients > 0"],
    ensures=["|shares| == numRecipients", "SumSeq(shares) == totalCents"],
    helper_functions=[
        {
            "name": "SumSeq",
            "dafny_code": "function SumSeq(s: seq<nat>): nat\n{\n  if |s| == 0 then 0 else s[0] + SumSeq(s[1..])\n}",
        }
    ],
)
REQUIREMENT = "split a payment of N cents evenly across k recipients"

_DECISION = Decision(
    finding=Finding(category="B", inputs={"totalCents": "0", "numRecipients": "3"}, output="[0, 0, 0]",
                     spec_justification="x", human_concern="y"),
    accepted=True,
)
ALL_ACCEPTED = ConfirmationResult(all_accepted=True, decisions=[_DECISION])
HAS_REJECTION = ConfirmationResult(all_accepted=False, decisions=[_DECISION], rejected_finding=_DECISION.finding)


class TestLowerToDafny(unittest.TestCase):
    def test_currently_identity_to_to_dafny(self):
        """Regression marker: if this ever fails, lower_to_dafny() has
        stopped being an identity function -- which is expected and fine
        once a real meta-spec IR exists, but should be a deliberate
        change, not a silent one."""
        self.assertEqual(lower_to_dafny(SPEC), SPEC.to_dafny())


class TestLockSpec(unittest.TestCase):
    def test_refuses_to_lock_with_a_rejection(self):
        with self.assertRaises(ValueError):
            lock_spec(SPEC, REQUIREMENT, HAS_REJECTION)

    def test_locks_successfully_when_all_accepted(self):
        locked = lock_spec(SPEC, REQUIREMENT, ALL_ACCEPTED)
        self.assertEqual(locked.method_name, "SplitPayment")
        self.assertEqual(locked.requirement, REQUIREMENT)
        self.assertEqual(locked.backend, "dafny")
        self.assertEqual(locked.finding_count, 1)

    def test_content_hash_is_correct_sha256_of_spec_text(self):
        locked = lock_spec(SPEC, REQUIREMENT, ALL_ACCEPTED)
        expected = hashlib.sha256(locked.spec_text.encode()).hexdigest()
        self.assertEqual(locked.content_hash, expected)

    def test_hash_changes_if_spec_text_changes(self):
        other_spec = DraftSpec(**{**SPEC.__dict__, "requires": ["numRecipients > 1"]})
        locked_a = lock_spec(SPEC, REQUIREMENT, ALL_ACCEPTED)
        locked_b = lock_spec(other_spec, REQUIREMENT, ALL_ACCEPTED)
        self.assertNotEqual(locked_a.content_hash, locked_b.content_hash)


class TestWriteLockedSpec(unittest.TestCase):
    def test_writes_valid_json_at_expected_path(self):
        locked = lock_spec(SPEC, REQUIREMENT, ALL_ACCEPTED)
        with tempfile.TemporaryDirectory() as tmp:
            specs_dir = Path(tmp)
            out_path = write_locked_spec(locked, specs_dir=specs_dir)
            self.assertEqual(out_path, specs_dir / "SplitPayment.locked.json")
            self.assertTrue(out_path.exists())
            data = json.loads(out_path.read_text())
            self.assertEqual(data["method_name"], "SplitPayment")
            self.assertEqual(data["content_hash"], locked.content_hash)


WHYML_SPEC = DraftSpec(
    method_name="apply_fee_cap",
    parameters=[{"name": "requested", "type": "int"}, {"name": "cap", "type": "int"}],
    return_name="result",
    return_type="int",
    requires=["requested >= 0", "cap >= 0"],
    ensures=["requested <= cap -> result = requested", "requested > cap -> result = cap"],
)


class TestLowerToWhyml(unittest.TestCase):
    def test_currently_identity_to_to_whyml(self):
        self.assertEqual(lower_to_whyml(WHYML_SPEC), WHYML_SPEC.to_whyml())


class TestLockSpecWhyML(unittest.TestCase):
    def test_locks_with_whyml_backend_and_rendering(self):
        locked = lock_spec(WHYML_SPEC, REQUIREMENT, ALL_ACCEPTED, backend="whyml")
        self.assertEqual(locked.backend, "whyml")
        self.assertEqual(locked.spec_text, WHYML_SPEC.to_whyml())
        self.assertIn("let function apply_fee_cap", locked.spec_text)

    def test_default_backend_is_still_dafny(self):
        locked = lock_spec(SPEC, REQUIREMENT, ALL_ACCEPTED)
        self.assertEqual(locked.backend, "dafny")
        self.assertEqual(locked.spec_text, SPEC.to_dafny())


if __name__ == "__main__":
    unittest.main()
