import unittest

from witness.draft import DraftSpec
from witness.implement import assemble_dafny, implement_and_verify

SPEC = DraftSpec(
    method_name="Double",
    parameters=[{"name": "x", "type": "nat"}],
    return_name="y",
    return_type="nat",
    requires=[],
    ensures=["y == 2 * x"],
    helper_functions=[],
)


class _FakeToolUseBlock:
    type = "tool_use"

    def __init__(self, input_data):
        self.input = input_data


class _FakeResponse:
    def __init__(self, content):
        self.content = content


class _ScriptedMessages:
    """Returns each entry in `bodies` in order, one per call to .create()."""

    def __init__(self, bodies: list[dict]):
        self._bodies = iter(bodies)
        self.call_count = 0

    def create(self, **kwargs):
        self.call_count += 1
        return _FakeResponse([_FakeToolUseBlock(next(self._bodies))])


class _FakeClient:
    def __init__(self, bodies: list[dict]):
        self.messages = _ScriptedMessages(bodies)


class TestAssembleDafny(unittest.TestCase):
    def test_renders_valid_structure(self):
        text = assemble_dafny(SPEC, "y := 2 * x;", [])
        self.assertIn("method Double(x: nat) returns (y: nat)", text)
        self.assertIn("ensures y == 2 * x", text)
        self.assertIn("y := 2 * x;", text)

    def test_includes_additional_lemmas_before_the_method(self):
        text = assemble_dafny(SPEC, "y := 2 * x;", [{"name": "Foo", "dafny_code": "lemma Foo() {}"}])
        self.assertIn("lemma Foo() {}", text)
        self.assertLess(text.index("lemma Foo"), text.index("method Double"))


class TestImplementAndVerify(unittest.TestCase):
    def test_succeeds_on_first_correct_attempt(self):
        client = _FakeClient([{"method_body": "y := 2 * x;", "additional_lemmas": []}])
        result = implement_and_verify(SPEC, client=client)
        self.assertTrue(result.success)
        self.assertEqual(result.attempts, 1)
        self.assertIn("y := 2 * x;", result.dfy_text)

    def test_retries_and_succeeds_on_second_attempt_with_error_feedback(self):
        client = _FakeClient(
            [
                {"method_body": "y := x;", "additional_lemmas": []},  # wrong, fails verification
                {"method_body": "y := 2 * x;", "additional_lemmas": []},  # correct
            ]
        )
        result = implement_and_verify(SPEC, max_attempts=3, client=client)
        self.assertTrue(result.success)
        self.assertEqual(result.attempts, 2)
        self.assertEqual(client.messages.call_count, 2)

    def test_reports_failure_and_last_error_when_budget_exhausted(self):
        client = _FakeClient(
            [
                {"method_body": "y := x;", "additional_lemmas": []},
                {"method_body": "y := x;", "additional_lemmas": []},
            ]
        )
        result = implement_and_verify(SPEC, max_attempts=2, client=client)
        self.assertFalse(result.success)
        self.assertEqual(result.attempts, 2)
        self.assertIsNotNone(result.last_error)


if __name__ == "__main__":
    unittest.main()
