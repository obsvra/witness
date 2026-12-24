"""Unit and live-Dafny tests for Unit 3: closed-loop redraft & convergence."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from witness.confirm import Decision, confirm_findings
from witness.converge import (
    check_constraints,
    converge_spec,
    filter_substantive_new_findings,
)
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.sanity_gate import DEFAULT_DAFNY_PATH
from witness.syntax_gate import SyntaxCheckResult


class _ScriptedAdapterClient:
    def __init__(self, payloads: list[dict]):
        self._payloads = iter(payloads)
        self.requests = []

    def call_structured(self, request):
        self.requests.append(request)
        return next(self._payloads)


def _scripted_ask(answers: list[str]):
    it = iter(answers)
    return lambda prompt: next(it)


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

REGRESSED_CLIFF_TAX_PAYLOAD = {
    "helper_functions": [],
    "method_name": "ComputeTax",
    "parameters": [{"name": "income", "type": "nat"}],
    "return_name": "tax",
    "return_type": "nat",
    "requires": ["income > 0"],  # breaks accepted income=0 -> tax=0!
    "ensures": [
        "income <= 10000 ==> tax == income * 10 / 100",
        "income > 10000 ==> tax == income * 20 / 100",
    ],
}

PROGRESSIVE_TAX_SPEC = DraftSpec(**PROGRESSIVE_TAX_PAYLOAD)
CLIFF_TAX_SPEC = DraftSpec(**CLIFF_TAX_PAYLOAD)
REGRESSED_CLIFF_TAX_SPEC = DraftSpec(**REGRESSED_CLIFF_TAX_PAYLOAD)

ZERO_TAX_FINDING = Finding(
    category="B",
    inputs={"income": "0"},
    output="0",
    spec_justification="income: nat allows 0",
    human_concern="zero income yields zero tax",
    gate_passed=True,
)

MARGINAL_10001_FINDING = Finding(
    category="A",
    inputs={"income": "10001"},
    output="1000",
    spec_justification="progressive bracket applies 20% only above 10000",
    human_concern="income of 10001 pays 1000 (progressive) rather than 2000 (cliff)",
    gate_passed=True,
)

CLIFF_10000_FINDING = Finding(
    category="B",
    inputs={"income": "10000"},
    output="1000",
    spec_justification="boundary income == 10000 stays in 10% bracket",
    human_concern="10000 pays 1000 while 10001 jumps to 2000",
    gate_passed=True,
)


def _tax_mock_verifier(spec: DraftSpec, finding: Finding) -> Finding:
    """Fast deterministic evaluator mimicking Dafny's CheckCandidate for unit tests."""
    if finding.category == "C" or not finding.output:
        return Finding(**{**finding.__dict__, "gate_passed": True, "gate_detail": "category C, not mechanically checkable"})
    income = int(finding.inputs["income"])
    tax = int(finding.output)
    if "income > 0" in spec.requires and not (income > 0):
        return Finding(**{**finding.__dict__, "gate_passed": False, "gate_detail": "model's claim was wrong: requires: income > 0"})
    is_cliff = any("tax == income * 20 / 100" in e for e in spec.ensures)
    expected = (income * 10 // 100) if income <= 10000 else (
        (income * 20 // 100) if is_cliff else (10000 * 10 // 100 + (income - 10000) * 20 // 100)
    )
    if tax == expected:
        return Finding(**{**finding.__dict__, "gate_passed": True, "gate_detail": "candidate genuinely satisfies the spec as claimed"})
    return Finding(**{**finding.__dict__, "gate_passed": False, "gate_detail": "model's claim was wrong: tax mismatch"})


class TestFeedbackCaptureAndFiltering(unittest.TestCase):
    def test_collect_feedback_records_note_in_decision_and_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = Path(tmp) / "confirmations.jsonl"
            prev_log = os.environ.get("WITNESS_LOG_CONFIRMATIONS")
            os.environ["WITNESS_LOG_CONFIRMATIONS"] = "true"
            try:
                result = confirm_findings(
                    PROGRESSIVE_TAX_SPEC,
                    [MARGINAL_10001_FINDING],
                    ask=_scripted_ask(["n", "Should be cliff-style: flat 20% on full income"]),
                    log_path=log_path,
                    collect_feedback=True,
                )
                self.assertFalse(result.all_accepted)
                self.assertEqual(result.rejection_note, "Should be cliff-style: flat 20% on full income")
                self.assertEqual(result.decisions[0].note, "Should be cliff-style: flat 20% on full income")
                record = json.loads(log_path.read_text().splitlines()[0])
                self.assertEqual(record["note"], "Should be cliff-style: flat 20% on full income")
            finally:
                if prev_log is None:
                    os.environ.pop("WITNESS_LOG_CONFIRMATIONS", None)
                else:
                    os.environ["WITNESS_LOG_CONFIRMATIONS"] = prev_log

    def test_filter_skips_nitpicks_and_already_accepted_duplicates(self):
        nitpick = Finding(
            category="C",
            inputs={},
            spec_justification="naming",
            human_concern="method name could be clearer",
            severity="nitpick",
            gate_passed=True,
        )
        accepted = [Decision(finding=ZERO_TAX_FINDING, accepted=True)]
        substantive, skipped = filter_substantive_new_findings(
            [ZERO_TAX_FINDING, nitpick, CLIFF_10000_FINDING],
            accepted,
        )
        self.assertEqual(substantive, [CLIFF_10000_FINDING])
        self.assertEqual(len(skipped), 2)

    def test_filter_deduplicates_near_duplicate_category_c_without_collapsing_distinct_ones(self):
        # Actual pair captured live from hybrid mode on ComputeShippingFee (2026-11-29).
        cat_c_symbolic = Finding(
            category="C",
            inputs={},
            spec_justification="orderTotal is typed int",
            human_concern="Fractional dollar amounts (e.g., $99.50 or $99.99) cannot be represented without converting to cents or using a real/decimal type.",
            gate_passed=True,
        )
        cat_c_concrete = Finding(
            category="C",
            inputs={"orderTotal": "99"},
            spec_justification="orderTotal: int only permits whole dollars",
            human_concern="Real-world order totals often include cents (e.g., $99.99), which cannot be represented as an integer number of dollars.",
            gate_passed=True,
        )
        cat_c_distinct = Finding(
            category="C",
            inputs={"orderTotal": "-5"},
            spec_justification="requires orderTotal >= 0",
            human_concern="Negative refund or credit orders are disallowed by the precondition.",
            gate_passed=True,
        )
        substantive, skipped = filter_substantive_new_findings(
            [cat_c_symbolic, cat_c_concrete, cat_c_distinct],
            [],
        )
        self.assertEqual(substantive, [cat_c_symbolic, cat_c_distinct])
        self.assertEqual(skipped, [cat_c_concrete])

    def test_filter_deduplicates_cross_category_and_cross_critic_concrete_duplicates(self):
        # Exact pair captured live from hybrid mode on PostTransaction: same (inputs, output)
        # emitted once as Category B (symbolic) and once as Category A (concrete), plus a
        # third finding with different numbers probing the same concern.
        sym = Finding(
            category="B",
            inputs={"balance": "10", "amount": "-35"},
            output="(true, -35)",
            spec_justification="symbolic witness",
            human_concern="Applying the $10 penalty to a -$25 balance produces a final balance of -$35, exceeding the $25 overdraft limit.",
            gate_passed=True,
        )
        conc_same = Finding(
            category="A",
            inputs={"balance": "10", "amount": "-35"},
            output="(true, -35)",
            spec_justification="concrete witness",
            human_concern="Assessing the $10 penalty pushes the final account balance to -$35, which exceeds the stated $25 negative balance limit.",
            gate_passed=True,
        )
        conc_other_nums = Finding(
            category="A",
            inputs={"balance": "1", "amount": "-26"},
            output="(true, -35)",
            spec_justification="concrete witness 2",
            human_concern="A human reading 'allow it to create a negative balance of up to $25' may expect the final balance after the $10 penalty not to go below -$25, whereas this produces -$35.",
            gate_passed=True,
        )
        distinct = Finding(
            category="A",
            inputs={"balance": "10", "amount": "-20"},
            output="(true, -10)",
            spec_justification="boundary",
            human_concern="An ending balance of exactly -$10 incurs no penalty.",
            gate_passed=True,
        )
        substantive, skipped = filter_substantive_new_findings([sym, conc_same, conc_other_nums, distinct], [])
        self.assertEqual(substantive, [sym, distinct])
        self.assertEqual(skipped, [conc_same, conc_other_nums])


class TestConvergeSpecUnit(unittest.TestCase):
    def test_converges_in_one_round_when_all_findings_accepted(self):
        draft_client = _ScriptedAdapterClient([CLIFF_TAX_PAYLOAD])
        critique_client = _ScriptedAdapterClient(
            [
                {
                    "findings": [
                        {
                            "category": "B",
                            "inputs": {"income": "0"},
                            "output": "0",
                            "spec_justification": "x",
                            "human_concern": "zero income yields zero tax",
                        }
                    ]
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            res = converge_spec(
                "compute tax",
                draft_client=draft_client,
                critique_client=critique_client,
                ask=_scripted_ask(["y"]),
                log_path=Path(tmp) / "log.jsonl",
                syntax_checker=lambda s: SyntaxCheckResult(passed=True),
                finding_verifier=_tax_mock_verifier,
            )
        self.assertTrue(res.converged)
        self.assertEqual(res.status, "converged")
        self.assertEqual(len(res.rounds), 1)
        self.assertEqual(len(res.accepted_decisions), 1)
        self.assertTrue(res.confirmation.all_accepted)

    def test_multi_round_convergence_redrafts_against_feedback_and_converges(self):
        draft_client = _ScriptedAdapterClient([PROGRESSIVE_TAX_PAYLOAD, CLIFF_TAX_PAYLOAD])
        critique_client = _ScriptedAdapterClient(
            [
                {
                    "findings": [
                        {
                            "category": "B",
                            "inputs": {"income": "0"},
                            "output": "0",
                            "spec_justification": "x",
                            "human_concern": "zero income",
                        },
                        {
                            "category": "A",
                            "inputs": {"income": "10001"},
                            "output": "1000",
                            "spec_justification": "progressive",
                            "human_concern": "progressive instead of cliff",
                        },
                    ]
                },
                {
                    "findings": [
                        # Duplicate of already-accepted finding (should be skipped automatically)
                        {
                            "category": "B",
                            "inputs": {"income": "0"},
                            "output": "0",
                            "spec_justification": "x",
                            "human_concern": "zero income",
                        },
                        # Pure nitpick (should be skipped automatically)
                        {
                            "category": "C",
                            "inputs": {},
                            "spec_justification": "style",
                            "human_concern": "rename parameter",
                            "severity": "nitpick",
                        },
                        # Genuine new boundary finding
                        {
                            "category": "B",
                            "inputs": {"income": "10000"},
                            "output": "1000",
                            "spec_justification": "boundary",
                            "human_concern": "10000 stays at 10%",
                        },
                    ]
                },
            ]
        )
        # Round 1: accept (0->0), reject (10001->1000) with note.
        # Round 2: only the new boundary finding (10000->1000) is asked -> accept!
        ask = _scripted_ask(["y", "n", "Use cliff-style flat 20% over 10000", "y"])
        with tempfile.TemporaryDirectory() as tmp:
            res = converge_spec(
                "compute income tax",
                draft_client=draft_client,
                critique_client=critique_client,
                ask=ask,
                log_path=Path(tmp) / "log.jsonl",
                syntax_checker=lambda s: SyntaxCheckResult(passed=True),
                finding_verifier=_tax_mock_verifier,
            )
        self.assertTrue(res.converged)
        self.assertEqual(len(res.rounds), 2)
        self.assertEqual(len(res.accepted_decisions), 2)
        self.assertEqual(len(res.rejected_decisions), 1)
        # Confirm Round 2 prompt carried prior feedback + user clarification into Stage [1]
        self.assertIn("Use cliff-style flat 20% over 10000", draft_client.requests[1].user_content)
        self.assertIn("MUST STILL PERMIT", draft_client.requests[1].user_content)
        self.assertIn("MUST NOW EXCLUDE", draft_client.requests[1].user_content)
        # Confirm Round 2 critic received already-settled decisions
        self.assertIn("Already-settled user decisions", critique_client.requests[1].user_content)
        # Confirm duplicate + nitpick were filtered on Round 2
        self.assertEqual(len(res.rounds[1].findings), 1)
        self.assertEqual(len(res.rounds[1].skipped_findings), 2)

    def test_constraint_gate_catches_unfixed_rejection_and_regression_before_asking_human(self):
        # Round 1: progressive tax.
        # Round 2 attempt 1: still progressive (unfixed rejection!).
        # Round 2 attempt 2: regressed cliff (fixes rejection, breaks accepted 0->0!).
        # Round 2 attempt 3: proper cliff (preserves 0->0 AND excludes 10001->1000!).
        draft_client = _ScriptedAdapterClient(
            [
                PROGRESSIVE_TAX_PAYLOAD,
                PROGRESSIVE_TAX_PAYLOAD,
                REGRESSED_CLIFF_TAX_PAYLOAD,
                CLIFF_TAX_PAYLOAD,
            ]
        )
        critique_client = _ScriptedAdapterClient(
            [
                {
                    "findings": [
                        {
                            "category": "B",
                            "inputs": {"income": "0"},
                            "output": "0",
                            "spec_justification": "x",
                            "human_concern": "zero income",
                        },
                        {
                            "category": "A",
                            "inputs": {"income": "10001"},
                            "output": "1000",
                            "spec_justification": "x",
                            "human_concern": "progressive instead of cliff",
                        },
                    ]
                },
                {"findings": []},  # Round 2: no remaining substantive findings -> instant converge
            ]
        )
        ask = _scripted_ask(["y", "n", "cliff-style"])
        with tempfile.TemporaryDirectory() as tmp:
            res = converge_spec(
                "compute income tax",
                max_draft_attempts=3,
                draft_client=draft_client,
                critique_client=critique_client,
                ask=ask,
                log_path=Path(tmp) / "log.jsonl",
                syntax_checker=lambda s: SyntaxCheckResult(passed=True),
                finding_verifier=_tax_mock_verifier,
            )
        self.assertTrue(res.converged)
        self.assertEqual(len(draft_client.requests), 4)
        self.assertIn("Unfixed REJECTED behavior", draft_client.requests[2].user_content)
        self.assertIn("Regression on previously ACCEPTED behavior", draft_client.requests[3].user_content)
        self.assertTrue(res.rounds[1].constraint_result.passed)

    def test_exhausting_constraint_retries_returns_constraint_failed(self):
        draft_client = _ScriptedAdapterClient(
            [PROGRESSIVE_TAX_PAYLOAD, PROGRESSIVE_TAX_PAYLOAD, PROGRESSIVE_TAX_PAYLOAD]
        )
        critique_client = _ScriptedAdapterClient(
            [
                {
                    "findings": [
                        {
                            "category": "A",
                            "inputs": {"income": "10001"},
                            "output": "1000",
                            "spec_justification": "x",
                            "human_concern": "progressive",
                        }
                    ]
                }
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            res = converge_spec(
                "compute income tax",
                max_draft_attempts=2,
                draft_client=draft_client,
                critique_client=critique_client,
                ask=_scripted_ask(["n", "make it cliff"]),
                log_path=Path(tmp) / "log.jsonl",
                syntax_checker=lambda s: SyntaxCheckResult(passed=True),
                finding_verifier=_tax_mock_verifier,
            )
        self.assertFalse(res.converged)
        self.assertEqual(res.status, "constraint_failed")
        self.assertTrue(any("Unfixed REJECTED behavior" in e for e in res.last_errors))

    def test_exhausting_max_rounds_returns_max_rounds_exceeded(self):
        draft_client = _ScriptedAdapterClient([PROGRESSIVE_TAX_PAYLOAD, CLIFF_TAX_PAYLOAD])
        critique_client = _ScriptedAdapterClient(
            [
                {
                    "findings": [
                        {
                            "category": "A",
                            "inputs": {"income": "10001"},
                            "output": "1000",
                            "spec_justification": "x",
                            "human_concern": "progressive",
                        }
                    ]
                },
                {
                    "findings": [
                        {
                            "category": "B",
                            "inputs": {"income": "10000"},
                            "output": "1000",
                            "spec_justification": "x",
                            "human_concern": "boundary",
                        }
                    ]
                },
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            res = converge_spec(
                "compute income tax",
                max_rounds=2,
                draft_client=draft_client,
                critique_client=critique_client,
                ask=_scripted_ask(["n", "cliff", "n", "strictly below 10000"]),
                log_path=Path(tmp) / "log.jsonl",
                syntax_checker=lambda s: SyntaxCheckResult(passed=True),
                finding_verifier=_tax_mock_verifier,
            )
        self.assertFalse(res.converged)
        self.assertEqual(res.status, "max_rounds_exceeded")
        self.assertEqual(len(res.rounds), 2)


def _dafny_binary_available() -> bool:
    candidate = Path(os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)
    return candidate.exists()


@unittest.skipUnless(_dafny_binary_available(), "Dafny toolchain binary not available")
class TestConstraintVerificationLiveDafny(unittest.TestCase):
    """Empirical end-to-end tests against the real pinned Dafny 4.11.0 toolchain."""

    def test_real_dafny_constraint_gate_distinguishes_unfixed_regressed_and_fixed_specs(self):
        accepted = [Decision(finding=ZERO_TAX_FINDING, accepted=True)]
        rejected = [Decision(finding=MARGINAL_10001_FINDING, accepted=False, note="cliff-style")]

        # Progressive spec still permits rejected 10001 -> 1000.
        unfixed = check_constraints(PROGRESSIVE_TAX_SPEC, accepted, rejected)
        self.assertFalse(unfixed.passed)
        self.assertEqual(len(unfixed.still_permitted_rejected), 1)
        self.assertEqual(unfixed.regressed_accepted, [])

        # Regressed cliff spec excludes 10001 -> 1000, but breaks accepted 0 -> 0 via `requires income > 0`.
        regressed = check_constraints(REGRESSED_CLIFF_TAX_SPEC, accepted, rejected)
        self.assertFalse(regressed.passed)
        self.assertEqual(len(regressed.regressed_accepted), 1)
        self.assertIn("requires: income > 0", regressed.regressed_accepted[0][1])

        # Clean cliff spec preserves 0 -> 0 AND excludes 10001 -> 1000!
        fixed = check_constraints(CLIFF_TAX_SPEC, accepted, rejected)
        self.assertTrue(fixed.passed, fixed.format_errors())

    def test_real_dafny_full_two_round_convergence_loop(self):
        draft_client = _ScriptedAdapterClient([PROGRESSIVE_TAX_PAYLOAD, CLIFF_TAX_PAYLOAD])
        critique_client = _ScriptedAdapterClient(
            [
                {
                    "findings": [
                        {
                            "category": "B",
                            "inputs": {"income": "0"},
                            "output": "0",
                            "spec_justification": "nat allows 0",
                            "human_concern": "zero income yields zero tax",
                        },
                        {
                            "category": "A",
                            "inputs": {"income": "10001"},
                            "output": "1000",
                            "spec_justification": "progressive bracket",
                            "human_concern": "10001 pays 1000 instead of 2000",
                        },
                    ]
                },
                {
                    "findings": [
                        {
                            "category": "B",
                            "inputs": {"income": "10000"},
                            "output": "1000",
                            "spec_justification": "inclusive upper bound",
                            "human_concern": "10000 pays 1000 while 10001 jumps to 2000",
                        }
                    ]
                },
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            res = converge_spec(
                "compute income tax: 10% up to 10000, 20% above 10000",
                draft_client=draft_client,
                critique_client=critique_client,
                ask=_scripted_ask(["y", "n", "cliff-style flat 20%", "y"]),
                log_path=Path(tmp) / "log.jsonl",
            )
        self.assertTrue(res.converged, res.last_errors)
        self.assertEqual(len(res.rounds), 2)
        self.assertTrue(res.rounds[1].constraint_result.passed)
        self.assertEqual(res.spec, CLIFF_TAX_SPEC)


if __name__ == "__main__":
    unittest.main()
