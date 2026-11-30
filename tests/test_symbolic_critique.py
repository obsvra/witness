"""Unit and live-Dafny tests for Unit 5: symbolic adversarial critique + Z3 CE extraction."""

import os
import tempfile
import unittest
from pathlib import Path

from evals.corpus import get_cases
from evals.runner import eval_critique
from witness.converge import converge_spec
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.sanity_gate import DEFAULT_DAFNY_PATH
from witness.symbolic_critique import (
    AttackExecutionResult,
    SymbolicAttack,
    build_adversary_attack_dfy,
    build_confirm_attack_dfy,
    execute_symbolic_attack,
    parse_dafny_counterexample,
    propose_symbolic_attacks,
)
from witness.syntax_gate import SyntaxCheckResult


class _ScriptedAdapterClient:
    def __init__(self, payloads: list[dict]):
        self._payloads = iter(payloads)
        self.requests = []

    def call_structured(self, request):
        self.requests.append(request)
        return next(self._payloads)


PROGRESSIVE_TAX_PAYLOAD = {
    "helper_functions": [],
    "method_name": "ComputeTax",
    "parameters": [{"name": "income", "type": "nat"}],
    "return_name": "tax",
    "return_type": "nat",
    "requires": [],
    "ensures": [
        "income <= 10000 ==> tax == income * 10 / 100",
        "income > 10000 ==> tax == 10000 * 10 / 100 + (income - 10000) * 20 / 100",
    ],
}

CLIFF_TAX_PAYLOAD = {
    "helper_functions": [],
    "method_name": "ComputeTax",
    "parameters": [{"name": "income", "type": "nat"}],
    "return_name": "tax",
    "return_type": "nat",
    "requires": [],
    "ensures": [
        "income <= 10000 ==> tax == income * 10 / 100",
        "income > 10000 ==> tax == income * 20 / 100",
    ],
}

PROGRESSIVE_TAX_SPEC = DraftSpec(**PROGRESSIVE_TAX_PAYLOAD)
CLIFF_TAX_SPEC = DraftSpec(**CLIFF_TAX_PAYLOAD)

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


class TestCounterexampleParser(unittest.TestCase):
    def test_parses_real_dafny_scalar_counterexample(self):
        raw = (
            "t.dfy(5,0): Error: a postcondition could not be proved on this return path\n"
            " Related counterexample:\n"
            " t.dfy(5,0): initial state:\n"
            " assume 16185 == income && 2237 == tax;\n"
            "  |\n"
        )
        bindings = parse_dafny_counterexample(raw, {"income": "nat", "tax": "nat"})
        self.assertEqual(bindings, {"income": "16185", "tax": "2237"})

    def test_parses_real_dafny_sequence_counterexample(self):
        raw = (
            "t.dfy(8,0): initial state:\n"
            " assume |shares| > 0 && |shares| > 1 && 17713 == totalCents && 2 == numRecipients "
            "&& 2 == |shares| && 8856 == shares[0] && 8857 == shares[1];\n"
            "  |\n"
        )
        bindings = parse_dafny_counterexample(
            raw,
            {"totalCents": "nat", "numRecipients": "nat", "shares": "seq<nat>"},
        )
        self.assertEqual(
            bindings,
            {"totalCents": "17713", "numRecipients": "2", "shares": "[8856, 8857]"},
        )

    def test_parses_negative_scalars_empty_seq_and_caps_huge_seq(self):
        raw = (
            "t.dfy(4,0): initial state:\n"
            " assume (-7) == delta && true == ok && 0 == |empty| && 5000 == |huge|;\n"
        )
        bindings = parse_dafny_counterexample(
            raw,
            {"delta": "int", "ok": "bool", "empty": "seq<int>", "huge": "seq<int>"},
        )
        self.assertEqual(bindings["delta"], "-7")
        self.assertEqual(bindings["ok"], "true")
        self.assertEqual(bindings["empty"], "[]")
        self.assertNotIn("huge", bindings)


class TestSymbolicAttackUnit(unittest.TestCase):
    def test_builds_adversary_attack_and_confirm_attack_lemmas(self):
        atk_src = build_adversary_attack_dfy(PROGRESSIVE_TAX_SPEC, "income > 10000 && tax < income * 20 / 100")
        self.assertIn("lemma AdversaryAttack(income: nat, tax: nat)", atk_src)
        self.assertIn("requires income <= 10000 ==> tax == income * 10 / 100", atk_src)
        self.assertIn("ensures !(income > 10000 && tax < income * 20 / 100)", atk_src)

        confirm_src = build_confirm_attack_dfy(
            PROGRESSIVE_TAX_SPEC,
            "income > 10000 && tax < income * 20 / 100",
            {"income": "16185", "tax": "2237"},
        )
        self.assertIn("lemma ConfirmAttack() returns (income: nat, tax: nat)", confirm_src)
        self.assertIn("ensures income > 10000 && tax < income * 20 / 100", confirm_src)
        self.assertIn("income := 16185;", confirm_src)
        self.assertIn("tax := 2237;", confirm_src)

    def test_rejects_cheating_attack_predicate_before_calling_dafny(self):
        attack = SymbolicAttack(
            category="A",
            attack_predicate="assume false; income > 0",
            spec_justification="x",
            human_concern="y",
        )
        res = execute_symbolic_attack(
            PROGRESSIVE_TAX_SPEC,
            attack,
            attack_verifier_fn=lambda _s: (_ for _ in ()).throw(AssertionError("should not run dafny")),
        )
        self.assertEqual(res.status, "invalid_attack")
        self.assertIsNone(res.finding)

    def test_distinguishes_syntax_error_and_unverified_witness(self):
        attack = SymbolicAttack("A", "income > 10000 && tax < income * 20 / 100", "x", "y")

        # Parse/type error must be invalid_attack, never mistaken for a counterexample.
        bad_syntax = execute_symbolic_attack(
            PROGRESSIVE_TAX_SPEC,
            attack,
            attack_verifier_fn=lambda _s: (False, "attack.dfy(4,12): Error: unresolved identifier: typo"),
        )
        self.assertEqual(bad_syntax.status, "invalid_attack")

        # Spurious Z3 witness that fails ConfirmAttack() must be rejected as unverified_witness.
        spurious = execute_symbolic_attack(
            PROGRESSIVE_TAX_SPEC,
            attack,
            attack_verifier_fn=lambda _s: (
                False,
                "attack.dfy(5,0): Error: a postcondition could not be proved on this return path\n"
                "attack.dfy(5,0): initial state:\n"
                "assume 10001 == income && 9999 == tax;\n",
            ),
            confirm_verifier_fn=lambda _s: (False, "Error: a postcondition could not be proved"),
        )
        self.assertEqual(spurious.status, "unverified_witness")
        self.assertIsNone(spurious.finding)

    def test_propose_symbolic_attacks_and_hybrid_eval_critique(self):
        cases = get_cases(case_ids=["income_tax_brackets"])
        sym_client = _ScriptedAdapterClient(
            [
                {
                    "attacks": [
                        {
                            "category": "A",
                            "attack_predicate": "income > 10000 && tax < income * 20 / 100",
                            "spec_justification": "progressive bracket allows less than 20% total",
                            "human_concern": "cliff bracket expectation violated",
                        }
                    ]
                }
            ]
        )
        concrete_client = _ScriptedAdapterClient(
            [
                {
                    "findings": [
                        {
                            "category": "B",
                            "inputs": {"income": "9"},
                            "output": "0",
                            "spec_justification": "integer division truncates",
                            "human_concern": "small income rounds down to 0 tax",
                        }
                    ]
                }
            ]
        )

        # Verify propose_symbolic_attacks directly.
        attacks = propose_symbolic_attacks(
            PROGRESSIVE_TAX_SPEC,
            cases[0].requirement,
            client=_ScriptedAdapterClient(
                [
                    {
                        "attacks": [
                            {
                                "category": "A",
                                "attack_predicate": "income > 10000 && tax < income * 20 / 100",
                                "spec_justification": "progressive",
                                "human_concern": "cliff",
                            }
                        ]
                    }
                ]
            ),
        )
        self.assertEqual(len(attacks), 1)

        # Verify hybrid eval_critique combines symbolic + concrete findings for full 2/2 trap recall!
        def fake_exec(_spec, atk: SymbolicAttack) -> AttackExecutionResult:
            finding = Finding(
                category=atk.category,
                inputs={"income": "16185"},
                output="2237",
                spec_justification=atk.spec_justification,
                human_concern=atk.human_concern,
                gate_passed=True,
                gate_detail="symbolic Z3 counterexample verified",
            )
            return AttackExecutionResult(attack=atk, status="attack_verified", finding=finding)

        def fake_concrete_verifier(_spec, f: Finding) -> Finding:
            return Finding(**{**f.__dict__, "gate_passed": True, "gate_detail": "ok"})

        summary = eval_critique(
            cases,
            model="gemini-3.8-flash",
            runner="sdk",
            client=concrete_client,
            symbolic_client=sym_client,
            critique_mode="hybrid",
            finding_verifier=fake_concrete_verifier,
            symbolic_attack_executor=fake_exec,
        )
        self.assertEqual(summary.runner, "sdk:hybrid")
        self.assertEqual(summary.traps_caught, 2)
        self.assertEqual(summary.micro_recall, 1.0)
        self.assertEqual(summary.micro_precision, 1.0)


def _dafny_binary_available() -> bool:
    candidate = Path(os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)
    return candidate.exists()


@unittest.skipUnless(_dafny_binary_available(), "Dafny toolchain binary not available")
class TestSymbolicCritiqueLiveDafny(unittest.TestCase):
    """Empirical end-to-end tests against the pinned Dafny 4.11.0 / Z3 binary."""

    def test_scalar_attack_synthesizes_and_constructively_verifies_counterexample(self):
        attack = SymbolicAttack(
            category="A",
            attack_predicate="income > 10000 && tax < income * 20 / 100",
            spec_justification="marginal bracket yields less than flat 20%",
            human_concern="progressive tax instead of cliff tax",
        )
        res = execute_symbolic_attack(PROGRESSIVE_TAX_SPEC, attack)
        self.assertEqual(res.status, "attack_verified", res.detail + "\n" + res.raw_output)
        self.assertIsNotNone(res.finding)
        self.assertTrue(res.finding.gate_passed)
        income = int(res.finding.inputs["income"])
        tax = int(res.finding.output)
        self.assertGreater(income, 10000)
        self.assertLess(tax, income * 20 // 100)

    def test_defended_spec_is_mathematically_proven_safe(self):
        attack = SymbolicAttack(
            category="A",
            attack_predicate="income > 10000 && tax < income * 20 / 100",
            spec_justification="marginal bracket yields less than flat 20%",
            human_concern="progressive tax instead of cliff tax",
        )
        res = execute_symbolic_attack(CLIFF_TAX_SPEC, attack)
        self.assertEqual(res.status, "defended", res.detail)
        self.assertIsNone(res.finding)

    def test_sequence_attack_reconstructs_and_verifies_split_payment_witness(self):
        attack = SymbolicAttack(
            category="A",
            attack_predicate="|shares| == 2 && shares[0] < shares[1]",
            spec_justification="spec does not pin tie-break order",
            human_concern="second recipient can receive more than first recipient",
        )
        res = execute_symbolic_attack(SPLIT_PAYMENT_SPEC, attack)
        self.assertEqual(res.status, "attack_verified", res.detail + "\n" + res.raw_output)
        self.assertIsNotNone(res.finding)
        self.assertEqual(res.finding.inputs["numRecipients"], "2")
        self.assertTrue(res.finding.output.startswith("["))

    def test_invalid_attack_predicate_syntax_is_classified_as_invalid_attack(self):
        attack = SymbolicAttack(
            category="A",
            attack_predicate="nonexistentVar > 0",
            spec_justification="bad",
            human_concern="bad",
        )
        res = execute_symbolic_attack(PROGRESSIVE_TAX_SPEC, attack)
        self.assertEqual(res.status, "invalid_attack", res.detail)
        self.assertIsNone(res.finding)

    def test_full_two_round_symbolic_convergence_loop_on_real_dafny(self):
        draft_client = _ScriptedAdapterClient([PROGRESSIVE_TAX_PAYLOAD, CLIFF_TAX_PAYLOAD])
        symbolic_client = _ScriptedAdapterClient(
            [
                {
                    "attacks": [
                        {
                            "category": "A",
                            "attack_predicate": "income > 10000 && tax < income * 20 / 100",
                            "spec_justification": "progressive bracket",
                            "human_concern": "marginal tax instead of cliff tax",
                        }
                    ]
                },
                {
                    "attacks": [
                        # Same attack on Round 2 -> Z3 proves the cliff spec DEFENDED!
                        {
                            "category": "A",
                            "attack_predicate": "income > 10000 && tax < income * 20 / 100",
                            "spec_justification": "check cliff fix",
                            "human_concern": "verify cliff tax holds",
                        }
                    ]
                },
            ]
        )

        def oracle(_spec, finding: Finding):
            if int(finding.inputs["income"]) > 10000 and int(finding.output) < int(finding.inputs["income"]) * 20 // 100:
                return False, "Use cliff-style flat 20% on entire income."
            return True, None

        with tempfile.TemporaryDirectory() as tmp:
            res = converge_spec(
                "compute income tax: 10% up to 10000, 20% above 10000",
                critique_mode="symbolic",
                draft_client=draft_client,
                symbolic_client=symbolic_client,
                decision_fn=oracle,
                log_path=Path(tmp) / "confirmations.jsonl",
            )
        self.assertTrue(res.converged, res.last_errors)
        self.assertEqual(len(res.rounds), 2)
        self.assertEqual(len(res.rejected_decisions), 1)
        self.assertEqual(res.rounds[1].findings, [])  # Round 2 attack was proven DEFENDED by Z3!
        self.assertEqual(res.spec, CLIFF_TAX_SPEC)


if __name__ == "__main__":
    unittest.main()
