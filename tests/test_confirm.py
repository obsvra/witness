import json
import os
import tempfile
import unittest
from pathlib import Path

from witness.confirm import ConfirmationResult, confirm_findings, render_finding
from witness.critique import Finding
from witness.draft import DraftSpec

SPEC = DraftSpec(
    method_name="SplitPayment",
    parameters=[{"name": "totalCents", "type": "nat"}, {"name": "numRecipients", "type": "nat"}],
    return_name="shares",
    return_type="seq<nat>",
    requires=["numRecipients > 0"],
    ensures=["|shares| == numRecipients", "SumSeq(shares) == totalCents"],
    helper_functions=[],
)

FINDING_WITH_OUTPUT = Finding(
    category="B",
    inputs={"totalCents": "2", "numRecipients": "5"},
    output="[1, 1, 0, 0, 0]",
    spec_justification="sum and length hold",
    human_concern="most recipients get nothing",
    gate_passed=True,
)

FINDING_WITHOUT_OUTPUT = Finding(
    category="C",
    inputs={"totalCents": "0", "numRecipients": "1"},
    output=None,
    spec_justification="type allows it",
    human_concern="the requirement implies N > 0",
    gate_passed=True,
)

# Real live data (2026-08-24): a category C finding where the model sent
# output="" instead of omitting the field or using null.
FINDING_WITH_EMPTY_STRING_OUTPUT = Finding(
    category="C",
    inputs={"N": "5", "k": "3"},
    output="",
    spec_justification="requirement never states recipients have an order",
    human_concern="no ordering guarantee for who gets extra cents",
    gate_passed=True,
)


def _scripted_ask(answers):
    it = iter(answers)
    return lambda prompt: next(it)


class TestRenderFinding(unittest.TestCase):
    def test_renders_call_and_output_when_present(self):
        text = render_finding(SPEC, FINDING_WITH_OUTPUT)
        self.assertIn("SplitPayment(totalCents=2, numRecipients=5)", text)
        self.assertIn("[1, 1, 0, 0, 0]", text)
        self.assertIn("most recipients get nothing", text)

    def test_renders_assumption_framing_when_no_output(self):
        text = render_finding(SPEC, FINDING_WITHOUT_OUTPUT)
        self.assertIn("assumption correct", text)
        self.assertNotIn("returns", text)

    def test_renders_assumption_framing_when_output_is_empty_string(self):
        """Real live data: a model sent output="" for a category C
        finding instead of omitting it or using null. Must render the
        same as no output at all, not "Calling X() returns .""."""
        text = render_finding(SPEC, FINDING_WITH_EMPTY_STRING_OUTPUT)
        self.assertIn("assumption correct", text)
        self.assertNotIn("returns", text)


class TestConfirmFindings(unittest.TestCase):
    def test_all_accepted_when_every_answer_is_yes(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "log.jsonl"
            result = confirm_findings(
                SPEC, [FINDING_WITH_OUTPUT, FINDING_WITHOUT_OUTPUT], ask=_scripted_ask(["y", "yes"]), log_path=log_path
            )
        self.assertIsInstance(result, ConfirmationResult)
        self.assertTrue(result.all_accepted)
        self.assertEqual(len(result.decisions), 2)
        self.assertTrue(all(d.accepted for d in result.decisions))
        self.assertIsNone(result.rejected_finding)

    def test_reject_halts_before_asking_about_remaining_findings(self):
        calls = []

        def ask(prompt):
            calls.append(prompt)
            return "n"

        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "log.jsonl"
            result = confirm_findings(
                SPEC, [FINDING_WITH_OUTPUT, FINDING_WITHOUT_OUTPUT], ask=ask, log_path=log_path
            )
        self.assertFalse(result.all_accepted)
        self.assertEqual(result.rejected_finding, FINDING_WITH_OUTPUT)
        self.assertEqual(len(calls), 1)  # never asked about the second finding

    def test_ambiguous_answer_treated_as_reject(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "log.jsonl"
            result = confirm_findings(SPEC, [FINDING_WITH_OUTPUT], ask=_scripted_ask(["sure I guess"]), log_path=log_path)
        self.assertFalse(result.all_accepted)


class TestLogging(unittest.TestCase):
    def test_no_log_written_by_default(self):
        prev = os.environ.pop("WITNESS_LOG_CONFIRMATIONS", None)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                log_path = Path(tmp) / "log.jsonl"
                confirm_findings(SPEC, [FINDING_WITH_OUTPUT], ask=_scripted_ask(["y"]), log_path=log_path)
                self.assertFalse(log_path.exists())
        finally:
            if prev is not None:
                os.environ["WITNESS_LOG_CONFIRMATIONS"] = prev

    def test_logs_jsonl_record_when_enabled(self):
        prev = os.environ.get("WITNESS_LOG_CONFIRMATIONS")
        os.environ["WITNESS_LOG_CONFIRMATIONS"] = "true"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                log_path = Path(tmp) / "log.jsonl"
                confirm_findings(SPEC, [FINDING_WITH_OUTPUT], ask=_scripted_ask(["y"]), log_path=log_path)
                self.assertTrue(log_path.exists())
                record = json.loads(log_path.read_text().splitlines()[0])
                self.assertEqual(record["method_name"], "SplitPayment")
                self.assertTrue(record["accepted"])
                self.assertEqual(record["finding"]["category"], "B")
        finally:
            if prev is None:
                os.environ.pop("WITNESS_LOG_CONFIRMATIONS", None)
            else:
                os.environ["WITNESS_LOG_CONFIRMATIONS"] = prev

    def test_no_log_written_when_disabled(self):
        prev = os.environ.get("WITNESS_LOG_CONFIRMATIONS")
        os.environ["WITNESS_LOG_CONFIRMATIONS"] = "false"
        try:
            with tempfile.TemporaryDirectory() as tmp:
                log_path = Path(tmp) / "log.jsonl"
                confirm_findings(SPEC, [FINDING_WITH_OUTPUT], ask=_scripted_ask(["y"]), log_path=log_path)
                self.assertFalse(log_path.exists())
        finally:
            if prev is None:
                os.environ.pop("WITNESS_LOG_CONFIRMATIONS", None)
            else:
                os.environ["WITNESS_LOG_CONFIRMATIONS"] = prev


if __name__ == "__main__":
    unittest.main()
