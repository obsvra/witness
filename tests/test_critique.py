"""Fixture-based tests for stage [2]. The Finding fixtures below are the
ACTUAL structured output captured from a live call to
nvidia/nemotron-3-ultra-550b-a55b:free against the real confirmed spec
(2026-08-24), not synthetic examples -- real evidence the gate accepts
genuine claims and rejects wrong ones."""

import shutil
import unittest

_HAS_WHY3 = shutil.which("why3") is not None
from unittest.mock import patch

from witness.critique import Finding, critique_and_verify, critique_spec, verify_finding
from witness.draft import DraftSpec

SPLIT_PAYMENT_SPEC = DraftSpec(
    method_name="SplitPayment",
    parameters=[{"name": "totalCents", "type": "nat"}, {"name": "numRecipients", "type": "nat"}],
    return_name="shares",
    return_type="seq<nat>",
    requires=["numRecipients > 0"],
    ensures=[
        "|shares| == numRecipients",
        "SumSeq(shares) == totalCents",
        "forall i, j :: 0 <= i < numRecipients && 0 <= j < numRecipients ==> shares[i] <= shares[j] + 1",
    ],
    helper_functions=[
        {
            "name": "SumSeq",
            "dafny_code": "function SumSeq(s: seq<nat>): nat\n{\n  if |s| == 0 then 0 else s[0] + SumSeq(s[1..])\n}",
        }
    ],
)

# Real findings from the live call.
REAL_TIE_BREAK_FINDING = Finding(
    category="C",
    inputs={"totalCents": "10", "numRecipients": "3"},
    output="[4, 3, 3]",
    spec_justification="max difference of 1 doesn't constrain which positions get the larger shares",
    human_concern="a human expects a deterministic rule for who gets the extra cent",
)
REAL_SPARSE_FAIRNESS_FINDING = Finding(
    category="B",
    inputs={"totalCents": "2", "numRecipients": "5"},
    output="[1, 1, 0, 0, 0]",
    spec_justification="satisfied by any sequence of five naturals summing to 2 with max diff <= 1",
    human_concern="most recipients get nothing",
)
REAL_DEGENERATE_FINDING = Finding(
    category="B",
    inputs={"totalCents": "0", "numRecipients": "3"},
    output="[0, 0, 0]",
    spec_justification="totalCents: nat permits 0",
    human_concern="splitting a zero-cent payment is degenerate",
)

# Hand-crafted, deliberately wrong: sum is right (50+50+0=100) but the
# fairness clause is badly violated (max-min=50, not <=1).
HALLUCINATED_FINDING = Finding(
    category="A",
    inputs={"totalCents": "100", "numRecipients": "3"},
    output="[50, 50, 0]",
    spec_justification="(deliberately wrong, for testing)",
    human_concern="test",
)


class _FakeToolCall:
    def __init__(self, arguments_json: str):
        self.function = type("F", (), {"arguments": arguments_json})()


class _FakeMessage:
    def __init__(self, tool_calls=None, content=None):
        self.tool_calls = tool_calls
        self.content = content


class _FakeChoice:
    def __init__(self, message):
        self.message = message


class _FakeResponse:
    def __init__(self, message):
        self.choices = [_FakeChoice(message)]


class _FakeCompletions:
    def __init__(self, response):
        self._response = response
        self.last_call_kwargs = None

    def create(self, **kwargs):
        self.last_call_kwargs = kwargs
        return self._response


class _FakeClient:
    def __init__(self, response):
        completions = _FakeCompletions(response)
        self.chat = type("Chat", (), {"completions": completions})()


class _EmptyChoicesResponse:
    """Mirrors a real, confirmed OpenRouter failure mode reproduced live
    (2026-08-24): a response with choices=None/empty, no exception
    raised. See critique.py's module docstring."""

    choices = None


class _ScriptedCompletions:
    def __init__(self, responses):
        self._responses = iter(responses)
        self.call_count = 0

    def create(self, **kwargs):
        self.call_count += 1
        return next(self._responses)


class _ScriptedClient:
    def __init__(self, responses):
        completions = _ScriptedCompletions(responses)
        self.chat = type("Chat", (), {"completions": completions})()


class TestVerifyFinding(unittest.TestCase):
    def test_genuine_sparse_fairness_finding_passes_gate(self):
        result = verify_finding(SPLIT_PAYMENT_SPEC, REAL_SPARSE_FAIRNESS_FINDING)
        self.assertTrue(result.gate_passed)

    def test_genuine_degenerate_finding_passes_gate(self):
        result = verify_finding(SPLIT_PAYMENT_SPEC, REAL_DEGENERATE_FINDING)
        self.assertTrue(result.gate_passed)

    def test_category_c_bypasses_gate_unconditionally(self):
        result = verify_finding(SPLIT_PAYMENT_SPEC, REAL_TIE_BREAK_FINDING)
        self.assertTrue(result.gate_passed)
        self.assertIn("not mechanically checkable", result.gate_detail)

    def test_hallucinated_finding_is_rejected_with_correct_clause_identified(self):
        result = verify_finding(SPLIT_PAYMENT_SPEC, HALLUCINATED_FINDING)
        self.assertFalse(result.gate_passed)
        self.assertIn("shares[i] <= shares[j] + 1", result.gate_detail)


class TestCritiqueSpec(unittest.TestCase):
    def test_parses_structured_response(self):
        import json

        args = json.dumps(
            {
                "findings": [
                    {
                        "category": "B",
                        "inputs": {"totalCents": "2", "numRecipients": "5"},
                        "output": "[1, 1, 0, 0, 0]",
                        "spec_justification": "x",
                        "human_concern": "y",
                    }
                ]
            }
        )
        client = _FakeClient(_FakeResponse(_FakeMessage(tool_calls=[_FakeToolCall(args)])))
        findings = critique_spec(SPLIT_PAYMENT_SPEC, "some requirement", client=client)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].category, "B")
        self.assertEqual(client.chat.completions.last_call_kwargs["tool_choice"], {"type": "function", "function": {"name": "submit_critique"}})

    def test_raises_clearly_if_model_ignores_tool_choice(self):
        client = _FakeClient(_FakeResponse(_FakeMessage(tool_calls=None, content="I'd rather just chat about it")))
        with self.assertRaises(ValueError):
            critique_spec(SPLIT_PAYMENT_SPEC, "some requirement", client=client)


class TestCritiqueAndVerify(unittest.TestCase):
    def test_filters_out_gate_failures_end_to_end(self):
        import json

        args = json.dumps(
            {
                "findings": [
                    {
                        "category": "B",
                        "inputs": {"totalCents": "2", "numRecipients": "5"},
                        "output": "[1, 1, 0, 0, 0]",
                        "spec_justification": "genuine",
                        "human_concern": "genuine",
                    },
                    {
                        "category": "A",
                        "inputs": {"totalCents": "100", "numRecipients": "3"},
                        "output": "[50, 50, 0]",
                        "spec_justification": "hallucinated",
                        "human_concern": "hallucinated",
                    },
                ]
            }
        )
        client = _FakeClient(_FakeResponse(_FakeMessage(tool_calls=[_FakeToolCall(args)])))
        results = critique_and_verify(SPLIT_PAYMENT_SPEC, "some requirement", client=client)
        # Only the genuine finding should survive -- the hallucinated one
        # is filtered out by the gate, not shown to a human.
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].spec_justification, "genuine")


class TestApiRetry(unittest.TestCase):
    """Confirmed live (2026-08-24): OpenRouter's free tier can return a
    response with choices=None/empty, no exception raised -- reproduced
    by crashing witness draft, then watching the IDENTICAL request
    succeed on the very next call. These fixtures simulate that exact
    real behavior, not a hypothetical failure mode."""

    def test_recovers_after_a_transient_empty_choices_response(self):
        import json

        args = json.dumps({"findings": []})
        good_response = _FakeResponse(_FakeMessage(tool_calls=[_FakeToolCall(args)]))
        client = _ScriptedClient([_EmptyChoicesResponse(), _EmptyChoicesResponse(), good_response])
        with patch("witness.critique.time.sleep"):
            findings = critique_spec(SPLIT_PAYMENT_SPEC, "some requirement", client=client)
        self.assertEqual(findings, [])
        self.assertEqual(client.chat.completions.call_count, 3)

    def test_raises_clear_error_when_every_attempt_fails(self):
        client = _ScriptedClient([_EmptyChoicesResponse(), _EmptyChoicesResponse(), _EmptyChoicesResponse()])
        with patch("witness.critique.time.sleep"):
            with self.assertRaises(RuntimeError):
                critique_spec(SPLIT_PAYMENT_SPEC, "some requirement", client=client)


# The ACTUAL drafted spec that crashed the pipeline live (2026-08-24) --
# uses array<int> instead of seq<int>, which broke the checker-builder's
# assumption that a literal-assigned local var supports .Length.
ARRAY_TYPED_SPEC = DraftSpec(
    method_name="payoutRequests",
    parameters=[{"name": "requests", "type": "array<int>"}, {"name": "balance", "type": "int"}],
    return_name="result",
    return_type="array<int>",
    requires=["balance >= 0", "forall i :: 0 <= i < requests.Length ==> requests[i] >= 0"],
    ensures=["result.Length == requests.Length"],
    helper_functions=[],
)


class TestCheckerBuildFailureHandling(unittest.TestCase):
    def test_array_typed_spec_fails_gate_gracefully_instead_of_crashing(self):
        """Regression test for the real live crash: verify_finding must
        never let a checker-build failure propagate as an uncaught
        subprocess.CalledProcessError."""
        finding = Finding(
            category="A",
            inputs={"requests": "[1, 2, 3]", "balance": "5"},
            output="[1, 2, 0]",
            spec_justification="x",
            human_concern="y",
        )
        result = verify_finding(ARRAY_TYPED_SPEC, finding)
        self.assertFalse(result.gate_passed)
        self.assertIn("could not mechanically verify", result.gate_detail)


# The ACTUAL drafted spec from the second real crash (2026-08-24) --
# PayoutWithdrawals, the first spec in this project with a seq<...>
# INPUT parameter (every prior case only had scalar inputs), which broke
# verify_finding's blind int(...) on every argument.
PAYOUT_SPEC = DraftSpec(
    method_name="PayoutWithdrawals",
    parameters=[{"name": "requests", "type": "seq<nat>"}, {"name": "balance", "type": "nat"}],
    return_name="result",
    return_type="seq<nat>",
    requires=[],
    ensures=["|result| == |requests|", "sumSeq(result) <= balance"],
    helper_functions=[
        {"name": "sumSeq", "dafny_code": "function sumSeq(s: seq<nat>): nat\n{\n  if |s| == 0 then 0 else s[0] + sumSeq(s[1..])\n}"}
    ],
)


class TestSeqTypedArguments(unittest.TestCase):
    def test_seq_input_parameter_no_longer_crashes(self):
        """Regression test for the second real live crash: verify_finding
        assumed every parameter was a scalar int -- ValueError: invalid
        literal for int() with base 10: '[]' the moment a spec had a
        seq<...> INPUT parameter, not just a seq<...> return type."""
        finding = Finding(
            category="B",
            inputs={"requests": "[]", "balance": "0"},
            output="[]",
            spec_justification="empty requests trivially satisfies both ensures clauses",
            human_concern="degenerate empty-list case",
        )
        result = verify_finding(PAYOUT_SPEC, finding)
        self.assertTrue(result.gate_passed)

    def test_seq_input_with_real_values(self):
        finding = Finding(
            category="B",
            inputs={"requests": "[3, 4]", "balance": "10"},
            output="[3, 4]",
            spec_justification="enough balance to pay both in full",
            human_concern="x",
        )
        result = verify_finding(PAYOUT_SPEC, finding)
        self.assertTrue(result.gate_passed)


# WhyML fixtures (2026-08-25) -- return_name "result" deliberately used:
# confirmed live this is what a real WhyML draft names it, and it's the
# exact collision case that broke the checker builder ("Formal
# parameters of program functions cannot be named 'result'") before
# _CHECKER_OUTPUT_PARAM was introduced to work around it.
FEE_CAP_SPEC_WHYML = DraftSpec(
    method_name="apply_fee_cap",
    parameters=[{"name": "requested", "type": "int"}, {"name": "cap", "type": "int"}],
    return_name="result",
    return_type="int",
    requires=["requested >= 0", "cap >= 0"],
    ensures=[
        "requested <= cap -> result = requested",
        "requested > cap -> result = cap",
        "result <= cap",
        "result >= 0",
    ],
)


class TestToExecutableBool(unittest.TestCase):
    def test_rewrites_implication_to_program_safe_form(self):
        from witness.critique import _to_executable_bool

        self.assertEqual(
            _to_executable_bool("requested <= cap -> result = requested"),
            "(not (requested <= cap)) || (result = requested)",
        )

    def test_passes_through_clauses_without_an_arrow(self):
        from witness.critique import _to_executable_bool

        self.assertEqual(_to_executable_bool("result <= cap"), "result <= cap")


class TestVerifyFindingWhyML(unittest.TestCase):
    """Real toolchain calls (`why3 execute`), same convention as the
    Dafny-side checker-gate tests above -- no reason to mock a local,
    deterministic CLI tool."""

    @unittest.skipUnless(_HAS_WHY3, "Why3 toolchain not installed")
    def test_rejects_a_wrong_claim(self):
        # requested > cap but claims output == requested: violates the
        # second ensures clause.
        finding = Finding(
            category="B",
            inputs={"requested": "100", "cap": "0"},
            output="100",
            spec_justification="x",
            human_concern="y",
        )
        result = verify_finding(FEE_CAP_SPEC_WHYML, finding, backend="whyml")
        self.assertFalse(result.gate_passed)
        self.assertIn("result = cap", result.gate_detail)

    @unittest.skipUnless(_HAS_WHY3, "Why3 toolchain not installed")
    def test_accepts_a_correct_claim(self):
        finding = Finding(
            category="B",
            inputs={"requested": "100", "cap": "0"},
            output="0",
            spec_justification="x",
            human_concern="y",
        )
        result = verify_finding(FEE_CAP_SPEC_WHYML, finding, backend="whyml")
        self.assertTrue(result.gate_passed)

    def test_category_c_still_bypasses_the_gate(self):
        finding = Finding(category="C", inputs={}, spec_justification="x", human_concern="y")
        result = verify_finding(FEE_CAP_SPEC_WHYML, finding, backend="whyml")
        self.assertTrue(result.gate_passed)


if __name__ == "__main__":
    unittest.main()
