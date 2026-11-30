"""Fixture-based tests for stage [1] -- per HARNESS.md's testing strategy,
plumbing tests use a fake client returning pre-recorded responses, not a
live API call. Live validation against a real model is deliberately
deferred until real API credentials are available (see draft_spec's
`client` parameter -- pass None with ANTHROPIC_API_KEY set to go live)."""

import unittest

from witness.draft import WHYML_SUBMIT_TOOL, DraftSpec, draft_spec


class _FakeToolUseBlock:
    type = "tool_use"

    def __init__(self, input_data):
        self.input = input_data


class _FakeResponse:
    def __init__(self, content):
        self.content = content


class _FakeMessages:
    def __init__(self, tool_input):
        self._tool_input = tool_input
        self.last_call_kwargs = None

    def create(self, **kwargs):
        self.last_call_kwargs = kwargs
        return _FakeResponse([_FakeToolUseBlock(self._tool_input)])


class _FakeClient:
    def __init__(self, tool_input):
        self.messages = _FakeMessages(tool_input)


SPLIT_PAYMENT_TOOL_INPUT = {
    "helper_functions": [
        {
            "name": "SumSeq",
            "dafny_code": "function SumSeq(s: seq<nat>): nat\n{\n  if |s| == 0 then 0 else s[0] + SumSeq(s[1..])\n}",
        }
    ],
    "method_name": "SplitPayment",
    "parameters": [{"name": "totalCents", "type": "nat"}, {"name": "numRecipients", "type": "nat"}],
    "return_name": "shares",
    "return_type": "seq<nat>",
    "requires": ["numRecipients > 0"],
    "ensures": [
        "|shares| == numRecipients",
        "SumSeq(shares) == totalCents",
        "forall i, j :: 0 <= i < numRecipients && 0 <= j < numRecipients ==> shares[i] <= shares[j] + 1",
    ],
}


class TestDraftSpec(unittest.TestCase):
    def test_parses_structured_response_into_draft_spec(self):
        client = _FakeClient(SPLIT_PAYMENT_TOOL_INPUT)
        spec = draft_spec("split a payment fairly", client=client)
        self.assertIsInstance(spec, DraftSpec)
        self.assertEqual(spec.method_name, "SplitPayment")
        self.assertEqual(len(spec.requires), 1)
        self.assertEqual(len(spec.ensures), 3)
        self.assertEqual(len(spec.helper_functions), 1)

    def test_to_dafny_renders_valid_looking_structure(self):
        client = _FakeClient(SPLIT_PAYMENT_TOOL_INPUT)
        spec = draft_spec("split a payment fairly", client=client)
        rendered = spec.to_dafny()
        self.assertIn("function SumSeq", rendered)
        self.assertIn("method SplitPayment(totalCents: nat, numRecipients: nat) returns (shares: seq<nat>)", rendered)
        self.assertIn("requires numRecipients > 0", rendered)
        self.assertIn("ensures SumSeq(shares) == totalCents", rendered)

    def test_model_resolution_uses_default_when_unset(self):
        client = _FakeClient(SPLIT_PAYMENT_TOOL_INPUT)
        draft_spec("split a payment fairly", client=client)
        self.assertEqual(client.messages.last_call_kwargs["model"], "claude-sonnet-5")

    def test_model_argument_overrides_default(self):
        client = _FakeClient(SPLIT_PAYMENT_TOOL_INPUT)
        draft_spec("split a payment fairly", model="claude-opus-5", client=client)
        self.assertEqual(client.messages.last_call_kwargs["model"], "claude-opus-5")

    def test_forces_structured_tool_output(self):
        """The whole point of using tool_choice: forced, not requested."""
        client = _FakeClient(SPLIT_PAYMENT_TOOL_INPUT)
        draft_spec("split a payment fairly", client=client)
        kwargs = client.messages.last_call_kwargs
        self.assertEqual(kwargs["tool_choice"], {"type": "tool", "name": "submit_draft_spec"})


# Real, live-drafted-shaped input for the WhyML backend (2026-08-25) --
# return_name "result" deliberately included: confirmed live this
# session that WhyML idiomatically drafts this, and it's the exact
# collision case that broke the checker builder in critique.py before
# being fixed there.
FEE_CAP_WHYML_TOOL_INPUT = {
    "helper_functions": [],
    "method_name": "apply_fee_cap",
    "parameters": [{"name": "requested", "type": "int"}, {"name": "cap", "type": "int"}],
    "return_name": "result",
    "return_type": "int",
    "requires": ["requested >= 0", "cap >= 0"],
    "ensures": ["requested <= cap -> result = requested", "requested > cap -> result = cap"],
}


class TestWhyMLRendering(unittest.TestCase):
    def test_backend_selects_whyml_prompt_and_tool(self):
        client = _FakeClient(FEE_CAP_WHYML_TOOL_INPUT)
        draft_spec("apply a fee cap", client=client, backend="whyml")
        kwargs = client.messages.last_call_kwargs
        self.assertEqual(kwargs["tools"], [WHYML_SUBMIT_TOOL])
        self.assertIn("WhyML", kwargs["system"])

    def test_to_whyml_renders_module_and_let_function_with_contract(self):
        client = _FakeClient(FEE_CAP_WHYML_TOOL_INPUT)
        spec = draft_spec("apply a fee cap", client=client, backend="whyml")
        rendered = spec.to_whyml()
        self.assertIn("module Apply_fee_cap", rendered)
        self.assertIn("let function apply_fee_cap (requested: int) (cap: int) : int", rendered)
        self.assertIn("requires { requested >= 0 }", rendered)
        self.assertIn("ensures  { requested <= cap -> result = requested }", rendered)
        self.assertIn("= any int", rendered)
        self.assertTrue(rendered.rstrip().endswith("end"))

    def test_default_backend_is_still_dafny(self):
        """Regression marker: adding the WhyML track must not change the
        default behavior of the existing Dafny path."""
        client = _FakeClient(SPLIT_PAYMENT_TOOL_INPUT)
        draft_spec("split a payment fairly", client=client)
        self.assertNotIn("WhyML", client.messages.last_call_kwargs["system"])


if __name__ == "__main__":
    unittest.main()
