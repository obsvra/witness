"""Unit and live-Dafny tests for Unit 6: Stage 0 Triage & Two-Step Ontology Synthesis."""

import os
import tempfile
import unittest
from pathlib import Path

from evals.corpus import get_cases
from evals.runner import eval_synthesis
from witness.converge import converge_spec
from witness.ontology import (
    AmbiguityQuestion,
    OntologyModel,
    check_ontology_syntax,
    draft_from_ontology,
    elicit_ambiguities,
    extract_and_check_ontology,
    extract_ontology,
    two_step_draft_and_check,
)
from witness.sanity_gate import DEFAULT_DAFNY_PATH
from witness.symbolic_critique import SymbolicAttack, execute_symbolic_attack
from witness.syntax_gate import SyntaxCheckResult, check_draft_syntax
from witness.triage import format_triage_report, triage_requirement


class _ScriptedAdapterClient:
    def __init__(self, payloads: list[dict]):
        self._payloads = iter(payloads)
        self.requests = []

    def call_structured(self, request):
        self.requests.append(request)
        return next(self._payloads)


STABLE_SORT_ONTOLOGY_PAYLOAD = {
    "datatypes": [
        {"name": "Pair", "dafny_code": "datatype Pair = Pair(key: int, val: int)"},
    ],
    "method_name": "StableSortPairs",
    "parameters": [{"name": "xs", "type": "seq<Pair>"}],
    "return_name": "sorted",
    "return_type": "seq<Pair>",
    "ambiguity_questions": [
        {
            "question_id": "sort_direction",
            "question": "Should keys be sorted ascending or descending?",
            "options": ["Ascending (non-decreasing)", "Descending (non-increasing)"],
            "default_assumption": "Ascending (non-decreasing)",
        }
    ],
}

STABLE_SORT_CONTRACTS_PAYLOAD = {
    "helper_functions": [
        {
            "name": "FilterKey",
            "dafny_code": (
                "function FilterKey(s: seq<Pair>, k: int): seq<Pair>\n"
                "{\n"
                "  if |s| == 0 then []\n"
                "  else if s[0].key == k then [s[0]] + FilterKey(s[1..], k)\n"
                "  else FilterKey(s[1..], k)\n"
                "}"
            ),
        }
    ],
    "requires": [],
    "ensures": [
        "|sorted| == |xs|",
        "multiset(sorted) == multiset(xs)",
        "forall i, j :: 0 <= i < j < |sorted| ==> sorted[i].key <= sorted[j].key",
        "forall k :: FilterKey(sorted, k) == FilterKey(xs, k)",
    ],
}

ORDER_STATE_ONTOLOGY = OntologyModel(
    method_name="TransitionOrder",
    parameters=[{"name": "current", "type": "OrderState"}, {"name": "paidAmount", "type": "nat"}, {"name": "total", "type": "nat"}],
    return_name="nextState",
    return_type="OrderState",
    datatypes=[{"name": "OrderState", "dafny_code": "datatype OrderState = Pending | Paid | Cancelled"}],
)


class TestStage0Triage(unittest.TestCase):
    def test_separates_verifiable_core_from_effectful_shell(self):
        client = _ScriptedAdapterClient(
            [
                {
                    "verifiable_core": [
                        {
                            "name": "SplitSettlement",
                            "summary": "Split payout cents across recipients fairly",
                            "requirement": "Split totalCents evenly across numRecipients with no lost cents.",
                            "rationale": "Pure integer arithmetic invariant.",
                        }
                    ],
                    "effectful_shell": [
                        {
                            "name": "StripePayoutAPI",
                            "summary": "Submit transfers over HTTP with exponential backoff",
                            "boundary_contract": "Consumes verified shares: seq<nat> from SplitSettlement.",
                            "rationale": "External network I/O and retries.",
                        },
                        {
                            "name": "ReceiptEmailer",
                            "summary": "Send confirmation emails after settlement",
                            "boundary_contract": "Triggered after StripePayoutAPI succeeds.",
                            "rationale": "External SMTP side effect.",
                        },
                    ],
                }
            ]
        )
        triage = triage_requirement(
            "Build a checkout settlement service that splits payouts fairly, calls Stripe with retries, and emails receipts.",
            client=client,
        )
        self.assertTrue(triage.formalizable)
        self.assertEqual(len(triage.verifiable_core), 1)
        self.assertEqual(len(triage.effectful_shell), 2)
        report = format_triage_report(triage)
        self.assertIn("SplitSettlement", report)
        self.assertIn("StripePayoutAPI", report)
        self.assertIn("Effectful Shell", report)

    def test_non_formalizable_pure_ui_returns_formalizable_false(self):
        client = _ScriptedAdapterClient(
            [
                {
                    "verifiable_core": [],
                    "effectful_shell": [
                        {
                            "name": "DarkModeToggle",
                            "summary": "Toggle CSS theme class in localStorage",
                            "boundary_contract": "UI-only state",
                            "rationale": "Pure DOM/styling behavior.",
                        }
                    ],
                }
            ]
        )
        triage = triage_requirement("Add a dark mode toggle button to the header.", client=client)
        self.assertFalse(triage.formalizable)
        self.assertIn("NONE", format_triage_report(triage))


class TestTwoStepOntologyUnit(unittest.TestCase):
    def test_elicit_ambiguities_supports_option_index_default_custom_and_non_interactive(self):
        ont = OntologyModel(
            method_name="Foo",
            parameters=[],
            return_name="r",
            return_type="int",
            ambiguity_questions=[
                AmbiguityQuestion("q1", "Rounding?", ["Floor", "Ceil"], "Floor"),
                AmbiguityQuestion("q2", "Zero input?", ["Allow", "Reject"], "Allow"),
                AmbiguityQuestion("q3", "Tie break?", ["First", "Last"], "First"),
            ],
        )
        answers = iter(["2", "", "Round half to even"])
        clar = elicit_ambiguities(ont, ask=lambda _p: next(answers), interactive=True)
        self.assertEqual(clar["q1"], "Ceil")
        self.assertEqual(clar["q2"], "Allow")
        self.assertEqual(clar["q3"], "Round half to even")

        non_int = elicit_ambiguities(ont, interactive=False)
        self.assertEqual(non_int, {"q1": "Floor", "q2": "Allow", "q3": "First"})

        prog = elicit_ambiguities(ont, answers_fn=lambda q: f"custom:{q.question_id}")
        self.assertEqual(prog["q1"], "custom:q1")

    def test_draft_from_ontology_locks_signature_and_datatypes_and_passes_clarifications(self):
        client = _ScriptedAdapterClient([STABLE_SORT_ONTOLOGY_PAYLOAD, STABLE_SORT_CONTRACTS_PAYLOAD])
        ont = extract_ontology("stable sort pairs by key", client=client)
        self.assertEqual(len(ont.datatypes), 1)
        self.assertEqual(ont.method_name, "StableSortPairs")

        spec = draft_from_ontology(
            "stable sort pairs by key",
            ont,
            clarifications={"sort_direction": "Ascending (non-decreasing)"},
            client=client,
        )
        self.assertEqual(spec.method_name, "StableSortPairs")
        self.assertEqual(spec.datatypes, ont.datatypes)
        self.assertEqual(spec.parameters, ont.parameters)
        self.assertIn("datatype Pair = Pair(key: int, val: int)", spec.to_dafny())
        self.assertIn("Ascending (non-decreasing)", client.requests[1].user_content)

    def test_two_step_converge_and_eval_synthesis_work_end_to_end(self):
        draft_client = _ScriptedAdapterClient([STABLE_SORT_ONTOLOGY_PAYLOAD, STABLE_SORT_CONTRACTS_PAYLOAD])
        critique_client = _ScriptedAdapterClient([{"findings": []}])

        with tempfile.TemporaryDirectory() as tmp:
            conv = converge_spec(
                "stable sort pairs by key",
                two_step=True,
                draft_client=draft_client,
                critique_client=critique_client,
                decision_fn=lambda _s, _f: (True, None),
                ambiguity_answers_fn=lambda q: q.default_assumption,
                log_path=Path(tmp) / "confirmations.jsonl",
                ontology_checker=lambda _o: SyntaxCheckResult(passed=True),
                syntax_checker=lambda _s: SyntaxCheckResult(passed=True),
            )
        self.assertTrue(conv.converged)
        self.assertEqual(conv.spec.method_name, "StableSortPairs")
        self.assertEqual(len(conv.spec.datatypes), 1)

        # Also verify eval_synthesis(two_step=True) reports runner="sdk:two-step".
        eval_client = _ScriptedAdapterClient([STABLE_SORT_ONTOLOGY_PAYLOAD, STABLE_SORT_CONTRACTS_PAYLOAD])
        cases = get_cases(case_ids=["stable_sort_pairs"])
        summary = eval_synthesis(
            cases,
            model="gemini-4-argon",
            runner="sdk",
            client=eval_client,
            two_step=True,
            ontology_checker=lambda _o: SyntaxCheckResult(passed=True),
            syntax_checker=lambda _s: SyntaxCheckResult(passed=True),
        )
        self.assertEqual(summary.runner, "sdk:two-step")
        self.assertEqual(summary.passed_count, 1)


def _dafny_binary_available() -> bool:
    candidate = Path(os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)
    return candidate.exists()


@unittest.skipUnless(_dafny_binary_available(), "Dafny toolchain binary not available")
class TestOntologyLiveDafny(unittest.TestCase):
    """Empirical tests against the pinned Dafny 4.11.0 binary."""

    def test_stable_sort_pairs_datatype_and_filterkey_spec_passes_real_dafny(self):
        client = _ScriptedAdapterClient([STABLE_SORT_ONTOLOGY_PAYLOAD, STABLE_SORT_CONTRACTS_PAYLOAD])
        spec, res, ont, clar = two_step_draft_and_check(
            "stable sort pairs by key",
            client=client,
            interactive=False,
        )
        self.assertTrue(res.passed, res.unexpected_errors)
        self.assertEqual(ont.method_name, "StableSortPairs")
        self.assertEqual(clar["sort_direction"], "Ascending (non-decreasing)")
        self.assertIn("datatype Pair", spec.to_dafny())

    def test_order_state_machine_datatype_works_with_ontology_and_symbolic_critique(self):
        ont_check = check_ontology_syntax(ORDER_STATE_ONTOLOGY)
        self.assertTrue(ont_check.passed, ont_check.unexpected_errors)

        spec_client = _ScriptedAdapterClient(
            [
                {
                    "helper_functions": [],
                    "requires": ["total > 0"],
                    "ensures": [
                        "current == Cancelled ==> nextState == Cancelled",
                        "current == Pending && paidAmount >= total ==> nextState == Paid",
                    ],
                }
            ]
        )
        spec = draft_from_ontology("transition order state", ORDER_STATE_ONTOLOGY, client=spec_client)
        syn = check_draft_syntax(spec)
        self.assertTrue(syn.passed, syn.unexpected_errors)

        # Attack: under-specified Pending + partial payment allows transitioning directly to Paid!
        atk = SymbolicAttack(
            category="A",
            attack_predicate="current == Pending && paidAmount < total && nextState == Paid",
            spec_justification="spec does not constrain Pending when paidAmount < total",
            human_concern="underpaid pending order can illegally transition to Paid",
        )
        res = execute_symbolic_attack(spec, atk)
        self.assertEqual(res.status, "attack_verified", res.detail + "\n" + res.raw_output)
        self.assertEqual(res.finding.output, "OrderState.Paid")


if __name__ == "__main__":
    unittest.main()
