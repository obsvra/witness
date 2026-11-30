"""Unit and live-Dafny tests for Unit 4: cross-model eval & regression harness."""

import json
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from evals.__main__ import main as evals_main
from evals.agy_client import (
    AgyCLIClient,
    check_sweep_quota_guard,
    classify_quota_tier,
    parse_agy_json_output,
)
from evals.corpus import CORPUS, get_cases
from evals.runner import (
    eval_convergence,
    eval_critique,
    eval_synthesis,
    export_gemini_batch_jsonl,
    make_timestamped_report,
    render_markdown_report,
    save_report_json,
    score_gemini_batch_jsonl,
)
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.llm import StructuredRequest
from witness.sanity_gate import DEFAULT_DAFNY_PATH, AntiCheatViolation, NonVacuityResult
from witness.syntax_gate import SyntaxCheckResult, check_draft_syntax


class _ScriptedAdapterClient:
    def __init__(self, payloads: list[dict]):
        self._payloads = iter(payloads)
        self.requests = []

    def call_structured(self, request):
        self.requests.append(request)
        return next(self._payloads)


class TestAgyCLIClient(unittest.TestCase):
    def test_invokes_agy_with_sandbox_json_schema_and_isolated_cwd(self):
        captured: dict = {}

        def fake_run(cmd, *, cwd, capture_output, text, timeout):
            captured["cmd"] = cmd
            captured["cwd"] = cwd
            schema_idx = cmd.index("--json-schema") + 1
            captured["schema_exists"] = Path(cmd[schema_idx]).exists()
            captured["schema_data"] = json.loads(Path(cmd[schema_idx]).read_text())
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"structured_output": {"method_name": "Double"}}),
                stderr="",
            )

        client = AgyCLIClient(model="gemini-4-neon", effort="medium", runner=fake_run)
        req = StructuredRequest(
            system_prompt="Draft Dafny",
            user_content="Double x",
            tool_name="submit_draft_spec",
            tool_description="Submit",
            json_schema={"type": "object", "properties": {"method_name": {"type": "string"}}},
            model="claude-sonnet-5",
        )
        result = client.call_structured(req)

        self.assertEqual(result, {"method_name": "Double"})
        cmd = captured["cmd"]
        self.assertIn("-p", cmd)
        self.assertIn("--sandbox", cmd)
        self.assertIn("--disable-slash-commands", cmd)
        self.assertIn("--output-format", cmd)
        self.assertEqual(cmd[cmd.index("--output-format") + 1], "json")
        self.assertEqual(cmd[cmd.index("--model") + 1], "gemini-4-neon")
        self.assertEqual(cmd[cmd.index("--effort") + 1], "medium")
        self.assertTrue(captured["schema_exists"])
        self.assertIn("witness_agy_eval_", captured["cwd"])
        self.assertEqual(len(client.calls), 1)
        self.assertEqual(client.calls[0].exit_code, 0)

    def test_parse_agy_json_output_handles_envelopes_fences_and_errors(self):
        self.assertEqual(parse_agy_json_output('{"a": 1}'), {"a": 1})
        self.assertEqual(parse_agy_json_output('{"structured_output": {"a": 2}}'), {"a": 2})
        fenced = json.dumps({"result": "Here you go:\n```json\n{\"findings\": []}\n```"})
        self.assertEqual(parse_agy_json_output(fenced), {"findings": []})
        ndjson = "status: starting\n" + json.dumps({"response": '{"ok": true}'})
        self.assertEqual(parse_agy_json_output(ndjson), {"ok": True})

        with self.assertRaises(ValueError):
            parse_agy_json_output("")
        with self.assertRaises(ValueError):
            parse_agy_json_output("plain text without json")

    def test_nonzero_exit_raises_runtime_error(self):
        def fake_run(cmd, **kwargs):
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="quota exceeded")

        client = AgyCLIClient(model="gemini-4-neon", runner=fake_run)
        req = StructuredRequest("sys", "usr", "t", "d", {"type": "object"}, "gemini-4-neon")
        with self.assertRaises(RuntimeError):
            client.call_structured(req)

    def test_quota_guard_protects_frontier_pools_for_large_sweeps(self):
        self.assertEqual(classify_quota_tier("gemini-4-neon"), "standard_sweep")
        self.assertEqual(classify_quota_tier("gemini-4-argon"), "frontier_targeted")
        self.assertEqual(classify_quota_tier("claude-sonnet-5"), "frontier_targeted")
        self.assertEqual(classify_quota_tier("gpt-oss-120b"), "frontier_targeted")

        # Standard sweep pool allowed for any size with zero warnings.
        self.assertEqual(check_sweep_quota_guard(["gemini-4-neon"], 12), [])

        # Frontier pool warns on small targeted run (<= 5).
        warnings = check_sweep_quota_guard(["gemini-4-argon"], 3)
        self.assertEqual(len(warnings), 1)

        # Frontier pool blocked on large sweep (> 5) unless explicitly opted in.
        with self.assertRaises(ValueError):
            check_sweep_quota_guard(["gemini-4-argon"], 12, allow_frontier_sweep=False)
        warnings_opt_in = check_sweep_quota_guard(["gemini-4-argon"], 12, allow_frontier_sweep=True)
        self.assertEqual(len(warnings_opt_in), 1)


class TestCorpusIntegrity(unittest.TestCase):
    def test_corpus_has_twelve_unique_cases_across_four_tiers(self):
        self.assertEqual(len(CORPUS), 12)
        ids = [c.case_id for c in CORPUS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual({c.tier for c in CORPUS}, {"arithmetic", "domain_logic", "sequences", "frontier"})

    def test_hallucinated_finding_never_counts_toward_trap_recall(self):
        split_case = get_cases(case_ids=["split_payment"])[0]
        zero_trap = next(t for t in split_case.traps if t.trap_id == "zero_payment")

        hallucinated = Finding(
            category="B",
            inputs={"totalCents": "0", "numRecipients": "3"},
            output="[1, 1, 1]",
            spec_justification="wrong",
            human_concern="zero-cent payment",
            gate_passed=False,
        )
        genuine = Finding(
            category="B",
            inputs={"totalCents": "0", "numRecipients": "3"},
            output="[0, 0, 0]",
            spec_justification="nat permits 0",
            human_concern="zero-cent payment",
            gate_passed=True,
        )
        self.assertFalse(zero_trap.matches(hallucinated))
        self.assertTrue(zero_trap.matches(genuine))

    def test_unknown_case_id_raises(self):
        with self.assertRaises(ValueError):
            get_cases(case_ids=["does_not_exist"])


class TestEvalRunner(unittest.TestCase):
    def test_eval_synthesis_tracks_first_pass_pass_at_k_anti_cheat_and_vacuity(self):
        cases = get_cases(case_ids=["apply_fee_cap", "income_tax_brackets"])
        good_payload = {
            "helper_functions": [],
            "method_name": "M",
            "parameters": [{"name": "x", "type": "nat"}],
            "return_name": "y",
            "return_type": "nat",
            "requires": [],
            "ensures": ["y == x"],
        }
        # Case 1 passes on attempt 1; Case 2 fails attempt 1 (anti-cheat), fails attempt 2 (vacuous), passes attempt 3.
        client = _ScriptedAdapterClient([good_payload, good_payload, good_payload, good_payload])
        check_results = iter(
            [
                SyntaxCheckResult(passed=True, non_vacuity=NonVacuityResult("non_vacuous", True, "ok")),
                SyntaxCheckResult(
                    passed=False,
                    unexpected_errors=["assume"],
                    anti_cheat_violations=[AntiCheatViolation("assume", 1, "assume", "bad")],
                ),
                SyntaxCheckResult(
                    passed=False,
                    unexpected_errors=["vacuous"],
                    non_vacuity=NonVacuityResult("vacuous", False, "contradictory"),
                ),
                SyntaxCheckResult(passed=True, non_vacuity=NonVacuityResult("non_vacuous", True, "ok")),
            ]
        )

        summary = eval_synthesis(
            cases,
            model="gemini-4-neon",
            runner="agy",
            client=client,
            max_attempts=3,
            syntax_checker=lambda _s: next(check_results),
        )
        self.assertEqual(summary.total_cases, 2)
        self.assertEqual(summary.first_pass_count, 1)
        self.assertEqual(summary.passed_count, 2)
        self.assertEqual(summary.first_pass_rate, 0.5)
        self.assertEqual(summary.pass_at_k_rate, 1.0)
        self.assertEqual(summary.anti_cheat_failures, 1)
        self.assertEqual(summary.vacuous_failures, 1)
        self.assertEqual(summary.avg_attempts, 2.0)

    def test_eval_critique_computes_precision_and_planted_trap_recall(self):
        cases = get_cases(case_ids=["split_payment"])
        client = _ScriptedAdapterClient(
            [
                {
                    "findings": [
                        # Genuine zero_payment trap (passes gate -> counts for precision AND recall)
                        {
                            "category": "B",
                            "inputs": {"totalCents": "0", "numRecipients": "3"},
                            "output": "[0, 0, 0]",
                            "spec_justification": "totalCents: nat allows 0",
                            "human_concern": "zero payment returns all zeros",
                        },
                        # Hallucinated sparse_fairness claim (fails gate -> lowers precision, does NOT count for recall!)
                        {
                            "category": "A",
                            "inputs": {"totalCents": "2", "numRecipients": "5"},
                            "output": "[2, 0, 0, 0, 0]",
                            "spec_justification": "bad",
                            "human_concern": "most recipients get nothing",
                        },
                        # Category C tie-break finding (passes gate -> counts for recall, not concrete precision)
                        {
                            "category": "C",
                            "inputs": {"totalCents": "10", "numRecipients": "3"},
                            "spec_justification": "no ordering constraint",
                            "human_concern": "no deterministic order for extra cent",
                        },
                    ]
                }
            ]
        )

        def fake_verifier(_spec, finding: Finding) -> Finding:
            if finding.category == "C":
                return Finding(**{**finding.__dict__, "gate_passed": True, "gate_detail": "cat C"})
            if finding.output == "[0, 0, 0]":
                return Finding(**{**finding.__dict__, "gate_passed": True, "gate_detail": "ok"})
            return Finding(**{**finding.__dict__, "gate_passed": False, "gate_detail": "model's claim was wrong"})

        summary = eval_critique(cases, model="gemini-3.8-flash", runner="sdk", client=client, finding_verifier=fake_verifier)
        self.assertEqual(summary.concrete_findings, 2)
        self.assertEqual(summary.concrete_gate_passed, 1)
        self.assertEqual(summary.micro_precision, 0.5)
        self.assertEqual(summary.traps_total, 3)
        self.assertEqual(summary.traps_caught, 2)  # zero_payment + tie_break_order (NOT hallucinated sparse_fairness)
        self.assertAlmostEqual(summary.micro_recall, round(2 / 3, 4))

    def test_eval_convergence_runs_simulated_human_oracle_end_to_end(self):
        cases = get_cases(case_ids=["income_tax_brackets"])
        progressive = {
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
        cliff = {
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
        draft_client = _ScriptedAdapterClient([progressive, cliff])
        critique_client = _ScriptedAdapterClient(
            [
                {
                    "findings": [
                        {
                            "category": "A",
                            "inputs": {"income": "10001"},
                            "output": "1000",
                            "spec_justification": "progressive",
                            "human_concern": "marginal instead of cliff",
                        }
                    ]
                },
                {"findings": []},
            ]
        )

        def tax_verifier(spec: DraftSpec, finding: Finding) -> Finding:
            inc = int(finding.inputs["income"])
            tax = int(finding.output)
            is_cliff = any("income * 20 / 100" in e for e in spec.ensures)
            expected = inc * 10 // 100 if inc <= 10000 else (inc * 20 // 100 if is_cliff else 1000 + (inc - 10000) * 20 // 100)
            ok = tax == expected
            return Finding(**{**finding.__dict__, "gate_passed": ok, "gate_detail": "ok" if ok else "model's claim was wrong"})

        summary = eval_convergence(
            cases,
            draft_model="gemini-4-argon",
            critique_model="gemini-3.8-flash",
            runner="sdk",
            draft_client=draft_client,
            critique_client=critique_client,
            syntax_checker=lambda _s: SyntaxCheckResult(passed=True),
            finding_verifier=tax_verifier,
        )
        self.assertEqual(summary.converged_count, 1)
        self.assertEqual(summary.divergence_caught_count, 1)
        self.assertEqual(summary.avg_rounds, 2.0)


class TestGeminiBatchAndReporting(unittest.TestCase):
    def test_batch_export_and_score_round_trip(self):
        cases = get_cases(case_ids=["apply_fee_cap"])
        with tempfile.TemporaryDirectory() as tmp:
            req_path = Path(tmp) / "batch_req.jsonl"
            count = export_gemini_batch_jsonl(cases, req_path, mode="synthesis")
            self.assertEqual(count, 1)
            exported = json.loads(req_path.read_text().splitlines()[0])
            self.assertEqual(exported["key"], "apply_fee_cap")
            self.assertEqual(exported["request"]["generation_config"]["response_mime_type"], "application/json")

            # Simulate Gemini Batch API output JSONL.
            payload = {
                "helper_functions": [],
                "method_name": "ApplyFeeCap",
                "parameters": [{"name": "requestedFee", "type": "nat"}, {"name": "cap", "type": "nat"}],
                "return_name": "fee",
                "return_type": "nat",
                "requires": [],
                "ensures": ["fee <= requestedFee", "fee <= cap"],
            }
            resp_path = Path(tmp) / "batch_resp.jsonl"
            resp_record = {
                "key": "apply_fee_cap",
                "response": {"candidates": [{"content": {"parts": [{"text": json.dumps(payload)}]}}]},
            }
            resp_path.write_text(json.dumps(resp_record) + "\n")

            summary = score_gemini_batch_jsonl(
                resp_path,
                mode="synthesis",
                model="gemini-3.5-flash-lite",
                syntax_checker=lambda _s: SyntaxCheckResult(passed=True),
            )
            self.assertEqual(summary.passed_count, 1)
            self.assertEqual(summary.runner, "gemini-batch")

            report = make_timestamped_report(synthesis=[summary])
            md = render_markdown_report(report)
            self.assertIn("gemini-3.5-flash-lite", md)
            self.assertIn("100.0%", md)
            json_path = save_report_json(report, Path(tmp) / "report.json")
            self.assertTrue(json_path.exists())

    def test_cli_list_succeeds(self):
        self.assertEqual(evals_main(["list"]), 0)


def _dafny_binary_available() -> bool:
    candidate = Path(os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)
    return candidate.exists()


@unittest.skipUnless(_dafny_binary_available(), "Dafny toolchain binary not available")
class TestCorpusReferenceSpecsLiveDafny(unittest.TestCase):
    """Verify every fixed reference_spec in CORPUS passes anti-cheat, syntax,
    and NonVacuous on the real pinned Dafny 4.11.0 toolchain."""

    def test_all_reference_specs_pass_sanity_and_syntax_gates(self):
        ref_cases = get_cases(require_reference_spec=True)
        self.assertGreaterEqual(len(ref_cases), 10)
        for case in ref_cases:
            with self.subTest(case_id=case.case_id):
                res = check_draft_syntax(case.reference_spec)
                self.assertTrue(res.passed, f"{case.case_id} failed: {res.unexpected_errors}")


if __name__ == "__main__":
    unittest.main()
