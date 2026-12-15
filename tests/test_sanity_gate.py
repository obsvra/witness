"""Unit tests for Unit 2: deterministic anti-cheat, NonVacuous, and Dafny diagnostic gates."""

import os
import unittest
from pathlib import Path
from unittest.mock import patch

from witness.draft import DraftSpec
from witness.implement import implement_and_verify
from witness.sanity_gate import (
    DEFAULT_DAFNY_PATH,
    build_is_vacuous_dfy,
    build_non_vacuous_dfy,
    check_anti_cheat,
    check_non_vacuity,
    classify_dafny_diagnostics,
    strip_comments_and_strings,
)
from witness.syntax_gate import check_draft_syntax, draft_and_check


class _FakeAdapterClient:
    def __init__(self, payloads: list[dict]):
        self._payloads = iter(payloads)
        self.requests = []

    def call_structured(self, request):
        self.requests.append(request)
        return next(self._payloads)


VALID_SPEC = DraftSpec(
    method_name="SplitPayment",
    parameters=[{"name": "totalCents", "type": "nat"}, {"name": "numRecipients", "type": "nat"}],
    return_name="shares",
    return_type="seq<nat>",
    requires=["numRecipients > 0"],
    ensures=["|shares| == numRecipients"],
)

CONTRADICTORY_SPEC = DraftSpec(
    method_name="Impossible",
    parameters=[{"name": "x", "type": "int"}],
    return_name="y",
    return_type="int",
    requires=["x > 5", "x < 3"],
    ensures=["y == x"],
)

NO_REQUIRES_SPEC = DraftSpec(
    method_name="Double",
    parameters=[{"name": "x", "type": "nat"}],
    return_name="y",
    return_type="nat",
    requires=[],
    ensures=["y == 2 * x"],
)


class TestCommentAndStringStripping(unittest.TestCase):
    def test_dafny_preserves_line_numbers_while_blanking_comments_and_strings(self):
        src = (
            "// assume false in comment\n"
            "/* nested /* {:axiom} */ comment\n"
            "   assume true; */\n"
            'var s := "requires false";\n'
            'var v := @"assume ""quoted""";\n'
            "assume realCheat;\n"
        )
        stripped = strip_comments_and_strings(src, backend="dafny")
        self.assertEqual(len(stripped.splitlines()), len(src.splitlines()))
        self.assertNotIn("axiom", stripped)
        self.assertNotIn("requires false", stripped)
        self.assertIn("assume realCheat;", stripped.splitlines()[5])

    def test_whyml_handles_nested_comments_and_strings(self):
        src = (
            "(* outer (* assume true *) comment *)\n"
            'let s = "axiom bad"\n'
            "axiom real_cheat: false\n"
        )
        stripped = strip_comments_and_strings(src, backend="whyml")
        self.assertNotIn("assume", stripped)
        self.assertIn("axiom real_cheat", stripped.splitlines()[2])


class TestAntiCheatGate(unittest.TestCase):
    def test_clean_dafny_passes(self):
        src = (
            "method Double(x: nat) returns (y: nat)\n"
            "  requires x >= 0\n"
            "  ensures y == 2 * x\n"
            "{\n"
            "  // Do not assume anything here; assert false would still be proved if used.\n"
            "  var expected := 2 * x;\n"
            "  y := expected;\n"
            "}\n"
        )
        result = check_anti_cheat(src, backend="dafny")
        self.assertTrue(result.passed, result.violations)

    def test_detects_assume_statement_with_line_number(self):
        src = "method Foo(x: int) returns (y: int)\n  ensures y > x\n{\n  assume false;\n  y := x;\n}\n"
        result = check_anti_cheat(src, backend="dafny")
        self.assertFalse(result.passed)
        self.assertEqual(result.violations[0].rule, "assume")
        self.assertEqual(result.violations[0].line, 4)

    def test_detects_axiom_verify_false_extern_and_expect(self):
        for rule, snippet in (
            ("axiom", "lemma {:axiom} Cheat() ensures false {}"),
            ("verify_false", "method {:verify false} M() {}"),
            ("extern", "method {:extern} M()"),
            ("expect", "method M(x: int) { expect x > 0; }"),
        ):
            with self.subTest(rule=rule):
                result = check_anti_cheat(snippet, backend="dafny")
                self.assertFalse(result.passed)
                self.assertIn(rule, [v.rule for v in result.violations])

    def test_detects_trivial_requires_false_without_false_positives(self):
        for bad in (
            "method M(x: int)\n  requires false\n{}",
            "method M(x: int)\n  requires (false)\n{}",
            "method M(x: int)\n  requires !true\n{}",
        ):
            result = check_anti_cheat(bad, backend="dafny")
            self.assertFalse(result.passed, bad)
            self.assertEqual(result.violations[0].rule, "requires_false")

        for ok in (
            "method M(flag: bool)\n  requires flag == false\n{}",
            "method M(x: int)\n  requires false || x > 0\n{}",
        ):
            result = check_anti_cheat(ok, backend="dafny")
            self.assertTrue(result.passed, f"Unexpected violation on {ok!r}: {result.violations}")

    def test_whyml_anti_cheat_catches_axiom_assume_and_requires_false(self):
        bad = "module M\n  axiom bad : false\n  let f (x: int) requires { false } = assume { true }; x\nend\n"
        result = check_anti_cheat(bad, backend="whyml")
        self.assertFalse(result.passed)
        self.assertEqual({v.rule for v in result.violations}, {"axiom", "assume", "requires_false"})

    def test_draft_syntax_gate_rejects_cheating_spec_before_running_dafny(self):
        bad_spec = DraftSpec(
            method_name="Cheater",
            parameters=[{"name": "x", "type": "int"}],
            return_name="y",
            return_type="int",
            requires=["false"],
            ensures=["y == x"],
        )
        # No dafny binary needed: anti-cheat short-circuits before invoking subprocess.
        result = check_draft_syntax(bad_spec, dafny_bin="/nonexistent/dafny")
        self.assertFalse(result.passed)
        self.assertEqual(result.anti_cheat_violations[0].rule, "requires_false")


class TestNonVacuityGate(unittest.TestCase):
    def test_synthesizes_constructive_non_vacuous_and_is_vacuous_lemmas(self):
        non_vac = build_non_vacuous_dfy(VALID_SPEC, witness={"totalCents": "0", "numRecipients": "1"})
        self.assertIn("lemma NonVacuous() returns (totalCents: nat, numRecipients: nat)", non_vac)
        self.assertIn("ensures (numRecipients > 0)", non_vac)
        self.assertIn("numRecipients := 1;", non_vac)

        is_vac = build_is_vacuous_dfy(CONTRADICTORY_SPEC)
        self.assertIn("lemma IsVacuous(x: int)", is_vac)
        self.assertIn("ensures !((x > 5) && (x < 3))", is_vac)

    def test_no_requires_passes_without_invoking_verifier(self):
        calls = []
        result = check_non_vacuity(NO_REQUIRES_SPEC, verifier_fn=lambda src: (calls.append(src), (True, ""))[1])
        self.assertTrue(result.passed)
        self.assertEqual(result.status, "non_vacuous")
        self.assertEqual(calls, [])

    def test_satisfiable_preconditions_extract_and_verify_witness(self):
        calls = []

        def fake_verify(src: str) -> tuple[bool, str]:
            calls.append(src)
            if "lemma IsVacuous" in src:
                return (
                    False,
                    "t.dfy(3,0): initial state:\nassume 0 == totalCents && 1 == numRecipients;\n",
                )
            return True, "Dafny program verifier finished with 1 verified, 0 errors"

        result = check_non_vacuity(VALID_SPEC, verifier_fn=fake_verify)
        self.assertTrue(result.passed)
        self.assertEqual(result.status, "non_vacuous")
        self.assertEqual(result.witness, {"totalCents": "0", "numRecipients": "1"})
        self.assertEqual(len(calls), 2)
        self.assertIn("lemma IsVacuous", calls[0])
        self.assertIn("lemma NonVacuous", calls[1])

    def test_contradictory_preconditions_fail_immediately_on_is_vacuous(self):
        calls = []

        def fake_verify(src: str) -> tuple[bool, str]:
            calls.append(src)
            return True, "Dafny program verifier finished with 1 verified, 0 errors"

        result = check_non_vacuity(CONTRADICTORY_SPEC, verifier_fn=fake_verify)
        self.assertFalse(result.passed)
        self.assertEqual(result.status, "vacuous")
        self.assertEqual(len(calls), 1)

    def test_unknown_vacuity_respects_strict_flag(self):
        def fake_verify(src: str) -> tuple[bool, str]:
            return False, "Error: a postcondition could not be proved"

        non_strict = check_non_vacuity(VALID_SPEC, strict=False, verifier_fn=fake_verify)
        self.assertTrue(non_strict.passed)
        self.assertEqual(non_strict.status, "unknown")

        strict = check_non_vacuity(VALID_SPEC, strict=True, verifier_fn=fake_verify)
        self.assertFalse(strict.passed)
        self.assertEqual(strict.status, "unknown")


class TestDafnyDiagnosticsAndRetryIntegration(unittest.TestCase):
    def test_classifies_trigger_noise_and_framing_errors_cleanly(self):
        raw = (
            "draft.dfy(10,2): Info: Selected triggers: {s[i]}\n\n"
            "draft.dfy(12,4): Error: insufficient reads clause to read array element\n\n"
            "draft.dfy(20,0): Error: a postcondition could not be proved on this return path\n\n"
            "draft.dfy(25,0): Error: unresolved identifier: foo\n"
        )
        diag = classify_dafny_diagnostics(raw, allow_stub_errors=True)
        self.assertEqual(len(diag.trigger_warnings), 1)
        self.assertEqual(len(diag.framing_errors), 1)
        self.assertIn("pure functional seq<T>", diag.framing_errors[0])
        self.assertEqual(len(diag.unexpected_errors), 1)
        self.assertIn("unresolved identifier: foo", diag.unexpected_errors[0])

    def test_stage6_rejects_cheating_implementation_and_feeds_error_to_retry(self):
        client = _FakeAdapterClient(
            [
                {"method_body": "assume false;\ny := 0;", "additional_lemmas": []},
                {"method_body": "y := 2 * x;", "additional_lemmas": []},
            ]
        )
        with patch("witness.implement._verify_text", return_value=(True, "verified")) as mock_verify:
            result = implement_and_verify(NO_REQUIRES_SPEC, max_attempts=3, client=client)

        self.assertTrue(result.success)
        self.assertEqual(result.attempts, 2)
        # First attempt was blocked by anti-cheat BEFORE calling Dafny.
        self.assertEqual(mock_verify.call_count, 1)
        self.assertIn("Anti-cheat violation (assume)", client.requests[1].user_content)

    def test_draft_and_check_retries_when_anti_cheat_rejects_first_draft(self):
        bad_payload = {
            "helper_functions": [],
            "method_name": "Bad",
            "parameters": [{"name": "x", "type": "int"}],
            "return_name": "y",
            "return_type": "int",
            "requires": ["false"],
            "ensures": ["y == x"],
        }
        good_payload = {
            "helper_functions": [],
            "method_name": "Good",
            "parameters": [{"name": "x", "type": "nat"}],
            "return_name": "y",
            "return_type": "nat",
            "requires": [],
            "ensures": ["y == 2 * x"],
        }
        client = _FakeAdapterClient([bad_payload, good_payload])

        def fake_run(cmd, *args, **kwargs):
            if "audit" in cmd:
                return type("Completed", (), {"returncode": 0, "stdout": "Dafny auditor completed with 0 findings\n", "stderr": ""})()
            return type("Completed", (), {"returncode": 0, "stdout": "", "stderr": ""})()

        with patch("witness.syntax_gate.subprocess.run", side_effect=fake_run):
            spec, result = draft_and_check("double a number", client=client)

        self.assertTrue(result.passed)
        self.assertEqual(spec.method_name, "Good")
        self.assertEqual(len(client.requests), 2)
        self.assertIn("requires_false", client.requests[1].user_content)


def _dafny_binary_available() -> bool:
    candidate = Path(os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)
    return candidate.exists()


@unittest.skipUnless(_dafny_binary_available(), "Dafny toolchain binary not available")
class TestNonVacuityLiveDafny(unittest.TestCase):
    """Empirical tests against the real pinned Dafny 4.11.0 / Z3 binary."""

    def test_valid_spec_is_proven_non_vacuous(self):
        result = check_non_vacuity(VALID_SPEC)
        self.assertTrue(result.passed, result.raw_output)
        self.assertEqual(result.status, "non_vacuous", result.raw_output)

    def test_contradictory_spec_is_proven_vacuous_and_rejected(self):
        result = check_non_vacuity(CONTRADICTORY_SPEC)
        self.assertFalse(result.passed, result.raw_output)
        self.assertEqual(result.status, "vacuous", result.raw_output)


if __name__ == "__main__":
    unittest.main()
