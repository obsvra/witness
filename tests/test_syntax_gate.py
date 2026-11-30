"""Tests use the ACTUAL structured output captured from live model calls
during this session (2026-08-23), not synthetic/imagined good or bad
specs -- real evidence that the gate catches real failure modes."""

import shutil
import unittest

_HAS_WHY3 = shutil.which("why3") is not None

from witness.draft import DraftSpec
from witness.syntax_gate import DEFAULT_MAX_DRAFT_ATTEMPTS, check_draft_syntax, draft_and_check

# Claude Sonnet 5's actual live response for the money-split requirement.
CLAUDE_DRAFT = DraftSpec(
    method_name="SplitPayment",
    parameters=[{"name": "N", "type": "int"}, {"name": "k", "type": "int"}],
    return_name="shares",
    return_type="seq<int>",
    requires=["N >= 0", "k >= 1"],
    ensures=[
        "|shares| == k",
        "SumSeq(shares) == N",
        "forall i :: 0 <= i < k ==> shares[i] >= 0",
        "forall i, j :: 0 <= i < k && 0 <= j < k ==> (shares[i] - shares[j] <= 1 && shares[j] - shares[i] <= 1)",
        "forall i :: 0 <= i < k ==> shares[i] == N / k || shares[i] == N / k + 1",
    ],
    helper_functions=[
        {
            "name": "SumSeq",
            "dafny_code": "function SumSeq(s: seq<int>): int\n{\n  if |s| == 0 then 0 else s[0] + SumSeq(s[1..])\n}",
        }
    ],
)

# nvidia/nemotron-3-ultra-550b-a55b:free's actual live response -- uses
# `.Length` on a seq (array syntax, not seq syntax) and an invented
# `.filter(lambda)` method that doesn't exist in Dafny.
NEMOTRON_ULTRA_DRAFT = DraftSpec(
    method_name="SplitPayment",
    parameters=[{"name": "N", "type": "nat"}, {"name": "k", "type": "nat"}],
    return_name="amounts",
    return_type="seq<int>",
    requires=["k > 0"],
    ensures=[
        "amounts.Length == k",
        "Sum(amounts) == N",
        "forall i :: 0 <= i < k ==> amounts[i] == N / k || amounts[i] == (N + k - 1) / k",
        "forall i, j :: 0 <= i < k && 0 <= j < k ==> amounts[i] - amounts[j] <= 1 && amounts[j] - amounts[i] <= 1",
        "|amounts.filter(x => x == (N + k - 1) / k)| == N % k",
    ],
    helper_functions=[
        {"name": "Sum", "dafny_code": "function Sum(s: seq<int>): int { if s == [] then 0 else s[0] + Sum(s[1..]) }"}
    ],
)

# nvidia/nemotron-3-nano-omni-30b-a3b-reasoning:free's actual live
# response -- uses `=>` instead of `==>`, a parse error (not just a
# resolution error), confirming the gate catches both categories.
NEMOTRON_REASONING_DRAFT = DraftSpec(
    method_name="SplitPayment",
    parameters=[{"name": "N", "type": "nat"}, {"name": "k", "type": "nat"}],
    return_name="amounts",
    return_type="seq<int>",
    requires=["k > 0"],
    ensures=[
        "|amounts| == k",
        "sum(amounts) == N",
        "forall i :: 0 <= i < |amounts| => (amounts[i] == (N / k)) || (amounts[i] == (N / k) + 1)",
    ],
    helper_functions=[],
)


class TestSyntaxGate(unittest.TestCase):
    def test_claude_draft_passes(self):
        result = check_draft_syntax(CLAUDE_DRAFT)
        self.assertTrue(result.passed, result.unexpected_errors)
        self.assertEqual(result.unexpected_errors, [])

    def test_nemotron_ultra_draft_fails_with_specific_errors(self):
        result = check_draft_syntax(NEMOTRON_ULTRA_DRAFT)
        self.assertFalse(result.passed)
        joined = "\n".join(result.unexpected_errors)
        self.assertIn("Length", joined)
        self.assertIn("filter", joined)

    def test_nemotron_reasoning_draft_fails_on_parse_error(self):
        result = check_draft_syntax(NEMOTRON_REASONING_DRAFT)
        self.assertFalse(result.passed)
        self.assertTrue(len(result.unexpected_errors) >= 1)


# WhyML fixtures (2026-08-25). Fee_cap: exactly what a live draft
# produces via the structured backend="whyml" path -- confirmed live to
# pass. Bad_habit: a realistic cross-language slip (Dafny's `nat` type
# and `==>` operator, neither valid in WhyML) -- confirmed live to fail
# with "unbound type symbol 'nat'", not guessed.
FEE_CAP_WHYML = DraftSpec(
    method_name="apply_fee_cap",
    parameters=[{"name": "requested", "type": "int"}, {"name": "cap", "type": "int"}],
    return_name="result",
    return_type="int",
    requires=["requested >= 0", "cap >= 0"],
    ensures=["requested <= cap -> result = requested", "requested > cap -> result = cap"],
)

DAFNY_HABIT_SLIP_WHYML = DraftSpec(
    method_name="apply_fee_cap",
    parameters=[{"name": "requested", "type": "nat"}, {"name": "cap", "type": "nat"}],
    return_name="result",
    return_type="int",
    requires=["requested >= 0"],
    ensures=["requested <= cap ==> result = requested"],
)


class TestSyntaxGateWhyML(unittest.TestCase):
    @unittest.skipUnless(_HAS_WHY3, "Why3 toolchain not installed")
    def test_real_draft_passes(self):
        result = check_draft_syntax(FEE_CAP_WHYML, backend="whyml")
        self.assertTrue(result.passed, result.unexpected_errors)

    @unittest.skipUnless(_HAS_WHY3, "Why3 toolchain not installed")
    def test_dafny_habit_slip_fails_with_unbound_type(self):
        result = check_draft_syntax(DAFNY_HABIT_SLIP_WHYML, backend="whyml")
        self.assertFalse(result.passed)
        self.assertIn("nat", "\n".join(result.unexpected_errors))

    def test_default_backend_is_still_dafny(self):
        """Regression marker: backend="whyml" must be opt-in."""
        result = check_draft_syntax(CLAUDE_DRAFT)
        self.assertTrue(result.passed)


class _FakeToolUseBlock:
    type = "tool_use"

    def __init__(self, input_data):
        self.input = input_data


class _FakeResponse:
    def __init__(self, content):
        self.content = content


class _ScriptedMessages:
    def __init__(self, tool_inputs):
        self._tool_inputs = iter(tool_inputs)
        self.call_count = 0
        self.last_call_kwargs = None

    def create(self, **kwargs):
        self.call_count += 1
        self.last_call_kwargs = kwargs
        return _FakeResponse([_FakeToolUseBlock(next(self._tool_inputs))])


class _ScriptedClient:
    def __init__(self, tool_inputs):
        self.messages = _ScriptedMessages(tool_inputs)


# Real shape of the failure hit live (2026-08-24): `.len()` instead of `|s|`.
BAD_TOOL_INPUT = {
    "method_name": "PayoutRequests",
    "parameters": [{"name": "requests", "type": "seq<int>"}, {"name": "balance", "type": "int"}],
    "return_name": "payouts",
    "return_type": "seq<int>",
    "requires": ["balance >= 0"],
    "ensures": ["payouts.len() == requests.len()"],
    "helper_functions": [],
}

GOOD_TOOL_INPUT = {
    "method_name": "Double",
    "parameters": [{"name": "x", "type": "nat"}],
    "return_name": "y",
    "return_type": "nat",
    "requires": [],
    "ensures": ["y == 2 * x"],
    "helper_functions": [],
}


class TestDraftAndCheck(unittest.TestCase):
    def test_succeeds_immediately_when_first_draft_is_valid(self):
        client = _ScriptedClient([GOOD_TOOL_INPUT])
        spec, result = draft_and_check("double a number", client=client)
        self.assertTrue(result.passed)
        self.assertEqual(client.messages.call_count, 1)

    def test_retries_with_the_real_parser_error_and_succeeds(self):
        client = _ScriptedClient([BAD_TOOL_INPUT, GOOD_TOOL_INPUT])
        spec, result = draft_and_check("pay out requests from a balance", client=client)
        self.assertTrue(result.passed)
        self.assertEqual(client.messages.call_count, 2)
        # Confirm the retry actually carried the real error forward, not
        # just re-asked blindly.
        second_call_content = client.messages.last_call_kwargs["messages"][0]["content"]
        self.assertIn("len", second_call_content)

    def test_reports_failure_after_exhausting_the_budget(self):
        client = _ScriptedClient([BAD_TOOL_INPUT] * DEFAULT_MAX_DRAFT_ATTEMPTS)
        spec, result = draft_and_check("pay out requests from a balance", client=client)
        self.assertFalse(result.passed)
        self.assertEqual(client.messages.call_count, DEFAULT_MAX_DRAFT_ATTEMPTS)


BAD_WHYML_TOOL_INPUT = {
    "method_name": "apply_fee_cap",
    "parameters": [{"name": "requested", "type": "nat"}, {"name": "cap", "type": "nat"}],
    "return_name": "result",
    "return_type": "int",
    "requires": ["requested >= 0"],
    "ensures": ["requested <= cap ==> result = requested"],
    "helper_functions": [],
}

GOOD_WHYML_TOOL_INPUT = {
    "method_name": "apply_fee_cap",
    "parameters": [{"name": "requested", "type": "int"}, {"name": "cap", "type": "int"}],
    "return_name": "result",
    "return_type": "int",
    "requires": ["requested >= 0"],
    "ensures": ["requested <= cap -> result = requested"],
    "helper_functions": [],
}


@unittest.skipUnless(_HAS_WHY3, "Why3 toolchain not installed")
class TestDraftAndCheckWhyML(unittest.TestCase):
    def test_retries_with_the_real_parser_error_and_succeeds(self):
        client = _ScriptedClient([BAD_WHYML_TOOL_INPUT, GOOD_WHYML_TOOL_INPUT])
        spec, result = draft_and_check("apply a fee cap", client=client, backend="whyml")
        self.assertTrue(result.passed)
        self.assertEqual(client.messages.call_count, 2)
        second_call_content = client.messages.last_call_kwargs["messages"][0]["content"]
        self.assertIn("nat", second_call_content)


if __name__ == "__main__":
    unittest.main()
