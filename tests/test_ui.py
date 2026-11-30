"""Integration tests for the Track 3 lightweight local web UI (`witness ui`).

Exercises real HTTP requests against `ThreadingHTTPServer` bound to an
ephemeral localhost port (`port=0`), covering:
  - Static HTML/CSS/JS asset delivery
  - Path-traversal protection on `/api/file`
  - Repo dashboard (`/api/repo`, `/api/repo/verify`, `/api/repo/build`)
  - Full multi-round adversarial interview (including two-step ambiguity
    clarification, Round 1 rejection with feedback note, Round 2 acceptance,
    locking, proof export, and artifact inspection)
  - Clean session cancellation without thread leaks
"""

from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from witness.build import BuildResult
from witness.confirm import ConfirmationResult
from witness.converge import ConvergenceResult, RoundRecord
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.implement import ImplementResult
from witness.ontology import AmbiguityQuestion, OntologyModel
from witness.repo_verify import FunctionVerifyReport, RepoVerifyReport
from witness.syntax_gate import SyntaxCheckResult
from witness.testgen import TestGenResult
from witness.ui import WitnessUIState, create_server


def _http_request(url: str, *, method: str = "GET", body: dict | None = None) -> tuple[int, str]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8")


def _sample_spec() -> DraftSpec:
    return DraftSpec(
        method_name="ComputeShippingFee",
        parameters=[{"name": "orderTotal", "type": "nat"}],
        return_name="fee",
        return_type="nat",
        requires=[],
        ensures=["orderTotal >= 100 ==> fee == 0", "0 < orderTotal < 100 ==> fee == 10"],
    )


class TestWitnessUI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="witness_ui_test_")
        self.repo_root = Path(self._tmp.name)
        (self.repo_root / "src").mkdir()
        (self.repo_root / "specs").mkdir()
        (self.repo_root / "src" / "split_payment.dfy").write_text(
            "method SplitPayment(totalCents: nat, numRecipients: nat) returns (shares: seq<nat>)\n"
            "  requires numRecipients > 0\n"
            "  ensures |shares| == numRecipients\n"
            "{ shares := seq(numRecipients, _ => 0); }\n"
        )

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _start_test_server(self, state: WitnessUIState):
        server, _ = create_server(self.repo_root, host="127.0.0.1", port=0, state=state)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return f"http://127.0.0.1:{port}"

    def test_static_assets_health_and_path_traversal_guard(self) -> None:
        state = WitnessUIState(self.repo_root)
        base = self._start_test_server(state)

        status, html = _http_request(f"{base}/")
        self.assertEqual(status, 200)
        self.assertIn("Witness", html)
        self.assertIn("/static/app.js", html)

        status_css, css = _http_request(f"{base}/static/app.css")
        self.assertEqual(status_css, 200)
        self.assertIn("--accent", css)

        status_js, js = _http_request(f"{base}/static/app.js")
        self.assertEqual(status_js, 200)
        self.assertIn("startInterview", js)

        status_404, _ = _http_request(f"{base}/static/nonexistent.js")
        self.assertEqual(status_404, 404)

        status_health, health_body = _http_request(f"{base}/api/health")
        self.assertEqual(status_health, 200)
        self.assertTrue(json.loads(health_body)["ok"])

        # Valid repo file inspect
        status_ok, file_body = _http_request(f"{base}/api/file?path=src/split_payment.dfy")
        self.assertEqual(status_ok, 200)
        self.assertIn("SplitPayment", json.loads(file_body)["content"])

        # Path traversal attempt blocked with 403
        status_forbid, _ = _http_request(f"{base}/api/file?path=../../../etc/passwd")
        self.assertEqual(status_forbid, 403)

    def test_repo_dashboard_verify_and_build_endpoints(self) -> None:
        def fake_verify_repo(manifest):
            return RepoVerifyReport(
                total=1,
                verified_count=1,
                refuted_count=0,
                unknown_count=0,
                cached_count=1,
                fresh_count=0,
                exit_code=0,
                elapsed_seconds=0.02,
                functions=[
                    FunctionVerifyReport(
                        name="SplitPayment",
                        impl_path="src/split_payment.dfy",
                        spec_path=None,
                        verdict="VERIFIED",
                        from_cache=True,
                        change_reasons=[],
                        elapsed_seconds=0.01,
                    )
                ],
            )

        def fake_build(dfy_path: Path, *, target: str = "py", out_dir: Path | None = None, method_name=None):
            out = out_dir or (self.repo_root / "dist" / "verified")
            out.mkdir(parents=True, exist_ok=True)
            ext = ".mjs" if target in ("js", "ts") else ".py"
            wrapper = out / f"split_payment{ext}"
            wrapper.write_text("// compiled\n")
            types = (out / "split_payment.d.ts") if target in ("js", "ts") else None
            if types:
                types.write_text("export function splitPayment(): number[];\n")
            return BuildResult(
                success=True,
                target=target,
                method_name="SplitPayment",
                out_dir=out,
                wrapper_path=wrapper,
                types_path=types,
                artifact_dir=out,
            )

        state = WitnessUIState(
            self.repo_root,
            verify_repo_fn=fake_verify_repo,
            build_fn=fake_build,
        )
        base = self._start_test_server(state)

        status, body = _http_request(f"{base}/api/repo")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(len(data["functions"]), 1)
        self.assertEqual(data["functions"][0]["verdict"], "UNCHECKED")

        status_v, body_v = _http_request(f"{base}/api/repo/verify", method="POST", body={})
        self.assertEqual(status_v, 200)
        vdata = json.loads(body_v)
        self.assertEqual(vdata["summary"]["verified_count"], 1)
        self.assertEqual(vdata["summary"]["cached_count"], 1)
        self.assertIn("SplitPayment", vdata["markdown_summary"])

        status_b, body_b = _http_request(
            f"{base}/api/repo/build",
            method="POST",
            body={"dfy_path": "src/split_payment.dfy", "target": "ts"},
        )
        self.assertEqual(status_b, 200)
        bdata = json.loads(body_b)
        self.assertTrue(bdata["success"])
        self.assertEqual(bdata["wrapper_path"], "dist/verified/split_payment.mjs")
        self.assertEqual(bdata["types_path"], "dist/verified/split_payment.d.ts")
        self.assertIn("import { splitPayment }", bdata["import_snippet"])

    def test_multi_round_interview_with_ambiguities_rejection_and_export(self) -> None:
        recorded_clarifications: dict[str, str] = {}
        recorded_notes: list[str | None] = []
        spec = _sample_spec()

        def fake_converge(
            requirement: str,
            *,
            confirm_round_fn=None,
            ambiguity_batch_fn=None,
            on_round_start=None,
            on_spec_ready=None,
            **kwargs,
        ) -> ConvergenceResult:
            ontology = OntologyModel(
                datatypes=[],
                method_name="ComputeShippingFee",
                parameters=[{"name": "orderTotal", "type": "nat"}],
                return_name="fee",
                return_type="nat",
                ambiguity_questions=[
                    AmbiguityQuestion(
                        question_id="q1",
                        question="What should a $0 order pay?",
                        options=["$0 (free)", "$10 flat fee"],
                        default_assumption="$0 (free)",
                    )
                ],
            )
            if ambiguity_batch_fn is not None:
                recorded_clarifications.update(ambiguity_batch_fn(ontology))

            # Round 1: user rejects finding 0 with note, accepts finding 1
            on_round_start(1, 3)
            on_spec_ready(1, spec, SyntaxCheckResult(passed=True))
            r1_findings = [
                Finding(
                    category="B",
                    inputs={"orderTotal": "0"},
                    output="10",
                    spec_justification="Symbolic attack confirmed orderTotal == 0 -> fee == 10",
                    human_concern="Empty $0 cart is charged $10 shipping.",
                    gate_passed=True,
                    gate_detail="Symbolic Z3 witness confirmed.",
                ),
                Finding(
                    category="A",
                    inputs={"orderTotal": "100"},
                    output="0",
                    spec_justification="orderTotal >= 100 ==> fee == 0",
                    human_concern="Boundary order of $100 gets free shipping.",
                    gate_passed=True,
                    gate_detail="Concrete witness verified.",
                ),
            ]
            c1 = confirm_round_fn(spec, r1_findings)
            self.assertFalse(c1.all_accepted)
            recorded_notes.append(c1.rejection_note)

            # Round 2: user accepts revised finding
            on_round_start(2, 3)
            on_spec_ready(2, spec, SyntaxCheckResult(passed=True))
            r2_findings = [
                Finding(
                    category="A",
                    inputs={"orderTotal": "0"},
                    output="0",
                    spec_justification="orderTotal == 0 ==> fee == 0",
                    human_concern="Empty $0 cart now has $0 shipping.",
                    gate_passed=True,
                    gate_detail="Concrete witness verified.",
                ),
            ]
            c2 = confirm_round_fn(spec, r2_findings)
            self.assertTrue(c2.all_accepted)

            agg = ConfirmationResult(all_accepted=True, decisions=c1.decisions[1:] + c2.decisions)
            return ConvergenceResult(
                converged=True,
                status="converged",
                spec=spec,
                confirmation=agg,
                rounds=[
                    RoundRecord(round_number=1, spec=spec, syntax_result=SyntaxCheckResult(passed=True), constraint_result=None, findings=r1_findings, confirmation=c1),
                    RoundRecord(round_number=2, spec=spec, syntax_result=SyntaxCheckResult(passed=True), constraint_result=None, findings=r2_findings, confirmation=c2),
                ],
                accepted_decisions=agg.decisions,
                rejected_decisions=[c1.decisions[0]],
            )

        def fake_implement(s: DraftSpec, **kwargs) -> ImplementResult:
            return ImplementResult(
                success=True,
                dfy_text=s.to_dafny().replace("// implementation goes here -- stage [6], not this stage", "fee := if orderTotal >= 100 || orderTotal == 0 then 0 else 10;"),
                attempts=1,
            )

        def fake_testgen(dfy_path: Path, *, method_name=None, out_path: Path | None = None):
            assert out_path is not None
            out_path.write_text("// generated boundary tests\n")
            return TestGenResult(success=True, method_name=method_name or "ComputeShippingFee", mode="Block", out_path=out_path, test_count=2)

        def fake_build(dfy_path: Path, *, target: str = "py", out_dir: Path | None = None, method_name=None):
            out = out_dir or (self.repo_root / "dist" / "verified")
            out.mkdir(parents=True, exist_ok=True)
            wrapper = out / ("compute_shipping_fee.mjs" if target == "ts" else "compute_shipping_fee.py")
            wrapper.write_text("# exported\n")
            types = (out / "compute_shipping_fee.d.ts") if target == "ts" else None
            if types:
                types.write_text("export function computeShippingFee(orderTotal: number): number;\n")
            return BuildResult(
                success=True,
                target=target,
                method_name="ComputeShippingFee",
                out_dir=out,
                wrapper_path=wrapper,
                types_path=types,
                artifact_dir=out,
            )

        state = WitnessUIState(
            self.repo_root,
            converge_fn=fake_converge,
            implement_fn=fake_implement,
            testgen_fn=fake_testgen,
            build_fn=fake_build,
        )
        base = self._start_test_server(state)

        status, body = _http_request(
            f"{base}/api/sessions",
            method="POST",
            body={
                "requirement": "Tiered shipping fee",
                "critique_mode": "hybrid",
                "two_step": True,
                "export_tests": True,
                "build_targets": ["py", "ts"],
            },
        )
        self.assertEqual(status, 201)
        sid = json.loads(body)["id"]

        def wait_for(target_status: str) -> dict:
            deadline = time.time() + 5.0
            while time.time() < deadline:
                _, raw = _http_request(f"{base}/api/sessions/{sid}")
                snap = json.loads(raw)
                if snap["status"] == target_status:
                    return snap
                time.sleep(0.03)
            self.fail(f"Timed out waiting for status={target_status!r}; last={snap}")

        # 1. Answer upfront ambiguity
        snap = wait_for("awaiting_ambiguities")
        self.assertEqual(len(snap["pending_ambiguities"]), 1)
        status_a, _ = _http_request(
            f"{base}/api/sessions/{sid}/ambiguities",
            method="POST",
            body={"answers": {"q1": "$0 (free)"}},
        )
        self.assertEqual(status_a, 200)

        # 2. Round 1 confirmation (reject #0 with note, accept #1)
        snap = wait_for("awaiting_confirmation")
        self.assertEqual(snap["current_round"], 1)
        self.assertEqual(len(snap["pending_findings"]), 2)
        self.assertEqual(snap["pending_findings"][0]["source"], "symbolic")
        status_d1, _ = _http_request(
            f"{base}/api/sessions/{sid}/decisions",
            method="POST",
            body={
                "decisions": [
                    {"index": 0, "accepted": False, "note": "$0 cart should be free"},
                    {"index": 1, "accepted": True, "note": ""},
                ]
            },
        )
        self.assertEqual(status_d1, 200)

        # 3. Round 2 confirmation (accept updated example)
        snap = wait_for("awaiting_confirmation")
        self.assertEqual(snap["current_round"], 2)
        self.assertEqual(len(snap["pending_findings"]), 1)
        status_d2, _ = _http_request(
            f"{base}/api/sessions/{sid}/decisions",
            method="POST",
            body={"decisions": [{"index": 0, "accepted": True, "note": ""}]},
        )
        self.assertEqual(status_d2, 200)

        # 4. Wait for full completion & verify exported artifacts
        done = wait_for("completed")
        self.assertEqual(recorded_clarifications, {"q1": "$0 (free)"})
        self.assertEqual(recorded_notes, ["$0 cart should be free"])
        self.assertEqual(done["result"]["method_name"], "ComputeShippingFee")
        self.assertEqual(done["result"]["rounds"], 2)
        self.assertEqual(len(done["result"]["exports"]), 2)
        self.assertEqual(done["result"]["dfy_path"], "src/compute_shipping_fee.dfy")
        self.assertEqual(done["result"]["test_path"], "src/compute_shipping_fee_tests.dfy")
        self.assertTrue((self.repo_root / done["result"]["lock_path"]).exists())

    def test_cancel_unblocks_waiting_session(self) -> None:
        spec = _sample_spec()

        def blocking_converge(requirement, *, confirm_round_fn=None, on_round_start=None, **kwargs):
            on_round_start(1, 3)
            confirm_round_fn(
                spec,
                [
                    Finding(
                        category="A",
                        inputs={"orderTotal": "0"},
                        output="10",
                        spec_justification="test",
                        human_concern="test",
                        gate_passed=True,
                    )
                ],
            )
            raise AssertionError("Should have raised _SessionCancelled")

        state = WitnessUIState(self.repo_root, converge_fn=blocking_converge)
        base = self._start_test_server(state)
        _, body = _http_request(f"{base}/api/sessions", method="POST", body={"requirement": "test cancel"})
        sid = json.loads(body)["id"]

        deadline = time.time() + 3.0
        while time.time() < deadline:
            _, raw = _http_request(f"{base}/api/sessions/{sid}")
            if json.loads(raw)["status"] == "awaiting_confirmation":
                break
            time.sleep(0.03)

        status_c, body_c = _http_request(f"{base}/api/sessions/{sid}/cancel", method="POST", body={})
        self.assertEqual(status_c, 200)
        self.assertEqual(json.loads(body_c)["status"], "cancelled")


if __name__ == "__main__":
    unittest.main()
