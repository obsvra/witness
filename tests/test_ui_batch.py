"""Integration tests for Phase 2 persistent Web UI batch queue, inbox, and triage."""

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
from witness.converge import DraftCritiqueStepResult
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.implement import ImplementResult
from witness.syntax_gate import SyntaxCheckResult
from witness.triage import CoreComponent, ShellBoundary, TriageResult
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


def _spec(name: str) -> DraftSpec:
    return DraftSpec(
        method_name=name,
        parameters=[{"name": "x", "type": "nat"}],
        return_name="y",
        return_type="nat",
        requires=[],
        ensures=["y == x"],
    )


class TestUIBatchAndPersistence(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="witness_ui_batch_test_")
        self.repo_root = Path(self._tmp.name)
        (self.repo_root / "src").mkdir()
        (self.repo_root / "specs").mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _boot(self, state: WitnessUIState):
        server, _ = create_server(self.repo_root, host="127.0.0.1", port=0, state=state)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        return server, f"http://127.0.0.1:{port}"

    def test_batch_lifecycle_restart_persistence_defer_ratify_and_retry(self) -> None:
        should_fail_first = {"flag": True}

        def fake_round(req: str, *, round_number: int, **kwargs):
            if "ZeroCase" in req:
                return DraftCritiqueStepResult(
                    status="zero_findings",
                    round_number=round_number,
                    spec=_spec("ZeroCase"),
                    syntax_result=SyntaxCheckResult(passed=True),
                    constraint_result=None,
                    substantive_findings=[],
                )
            if "RetryCase" in req and should_fail_first["flag"]:
                should_fail_first["flag"] = False
                return DraftCritiqueStepResult(
                    status="syntax_failed",
                    round_number=round_number,
                    spec=_spec("RetryCase"),
                    syntax_result=SyntaxCheckResult(passed=False, unexpected_errors=["transient error"]),
                    constraint_result=None,
                    last_errors=["transient error"],
                )
            return DraftCritiqueStepResult(
                status="findings_ready",
                round_number=round_number,
                spec=_spec("EdgeCase"),
                syntax_result=SyntaxCheckResult(passed=True),
                constraint_result=None,
                substantive_findings=[
                    Finding(
                        category="B",
                        inputs={"x": "0"},
                        output="0",
                        spec_justification="id",
                        human_concern="Zero input returns 0.",
                        gate_passed=True,
                    )
                ],
            )

        def fake_implement(s: DraftSpec, **kwargs) -> ImplementResult:
            return ImplementResult(
                success=True,
                dfy_text=s.to_dafny().replace("// implementation goes here -- stage [6], not this stage", "y := x;"),
                attempts=1,
            )

        def fake_build(dfy_path: Path, *, target: str = "py", out_dir: Path | None = None, method_name=None):
            out = out_dir or (self.repo_root / "dist" / "verified")
            out.mkdir(parents=True, exist_ok=True)
            wrapper = out / f"{method_name.lower()}.py"
            wrapper.write_text("# compiled\n")
            return BuildResult(
                success=True,
                target=target,
                method_name=method_name or "Fn",
                out_dir=out,
                wrapper_path=wrapper,
                artifact_dir=out,
            )

        def fake_triage(req: str, **kwargs):
            return TriageResult(
                original_requirement=req,
                verifiable_core=[
                    CoreComponent(name="FeeCore", summary="Calc fee", requirement="Pure fee calc", rationale="Deterministic")
                ],
                effectful_shell=[
                    ShellBoundary(name="Webhook", summary="Send email", boundary_contract="POST", rationale="I/O")
                ],
            )

        state1 = WitnessUIState(
            self.repo_root,
            round_fn=fake_round,
            implement_fn=fake_implement,
            build_fn=fake_build,
            triage_fn=fake_triage,
            worker_concurrency=1,
        )
        server1, base1 = self._boot(state1)

        try:
            # Verify static page includes Batch & Inbox tab
            st_html, html = _http_request(f"{base1}/")
            self.assertEqual(st_html, 200)
            self.assertIn("Batch &amp; Inbox", html)
            self.assertIn("inbox-count-pill", html)

            # Triage endpoint
            st_tri, tri_body = _http_request(
                f"{base1}/api/triage",
                method="POST",
                body={"requirement": "Checkout system with fee and webhook"},
            )
            self.assertEqual(st_tri, 200)
            self.assertEqual(json.loads(tri_body)["verifiable_core"][0]["name"], "FeeCore")

            # Create batch with 3 requirements (EdgeCase, ZeroCase, RetryCase)
            st_b, b_body = _http_request(
                f"{base1}/api/batches",
                method="POST",
                body={
                    "name": "sprint-1",
                    "items": [
                        {"label": "EdgeCase", "requirement": "EdgeCase rule"},
                        {"label": "ZeroCase", "requirement": "ZeroCase rule"},
                        {"label": "RetryCase", "requirement": "RetryCase rule"},
                    ],
                    "defaults": {"export_tests": False, "build_targets": ["py"]},
                },
            )
            self.assertEqual(st_b, 201)
            batch_data = json.loads(b_body)
            bid = batch_data["id"]
            sid_edge, sid_zero, sid_retry = batch_data["session_ids"]

            def wait_status(base: str, sid: str, target: str) -> dict:
                deadline = time.time() + 6.0
                last = {}
                while time.time() < deadline:
                    _, raw = _http_request(f"{base}/api/sessions/{sid}")
                    last = json.loads(raw)
                    if last["status"] == target:
                        return last
                    time.sleep(0.03)
                self.fail(f"Timed out waiting for {sid} == {target!r}; got {last}")

            wait_status(base1, sid_edge, "awaiting_confirmation")
            wait_status(base1, sid_zero, "awaiting_ratification")
            wait_status(base1, sid_retry, "failed")

            # Check inbox count
            st_in, in_body = _http_request(f"{base1}/api/inbox")
            self.assertEqual(st_in, 200)
            self.assertEqual(json.loads(in_body)["count"], 2)

            # Defer EdgeCase partially before server restart
            st_def, def_body = _http_request(
                f"{base1}/api/sessions/{sid_edge}/decisions",
                method="POST",
                body={
                    "decisions": [{"index": 0, "verdict": "defer"}],
                    "allow_partial": True,
                    "actor": "kevin",
                },
            )
            self.assertEqual(st_def, 200)
            self.assertEqual(json.loads(def_body)["pending_findings"][0]["verdict"], "defer")
        finally:
            server1.shutdown()
            server1.server_close()
            state1.shutdown()

        # Server 2 restarts on the SAME repo_root and sees persisted state!
        state2 = WitnessUIState(
            self.repo_root,
            round_fn=fake_round,
            implement_fn=fake_implement,
            build_fn=fake_build,
            worker_concurrency=1,
        )
        server2, base2 = self._boot(state2)
        try:
            st_s, raw_edge = _http_request(f"{base2}/api/sessions/{sid_edge}")
            self.assertEqual(st_s, 200)
            snap_edge = json.loads(raw_edge)
            self.assertEqual(snap_edge["status"], "awaiting_confirmation")
            self.assertEqual(snap_edge["pending_findings"][0]["verdict"], "defer")

            # Accept EdgeCase, ratify ZeroCase, retry RetryCase
            st_acc, _ = _http_request(
                f"{base2}/api/sessions/{sid_edge}/decisions",
                method="POST",
                body={"decisions": [{"index": 0, "verdict": "accept"}], "actor": "kevin"},
            )
            self.assertEqual(st_acc, 200)

            st_rat, _ = _http_request(
                f"{base2}/api/sessions/{sid_zero}/ratify",
                method="POST",
                body={"approve": True, "actor": "kevin"},
            )
            self.assertEqual(st_rat, 200)

            st_ret, _ = _http_request(
                f"{base2}/api/sessions/{sid_retry}/retry",
                method="POST",
                body={},
            )
            self.assertEqual(st_ret, 200)

            def wait_status2(sid: str, target: str) -> dict:
                deadline = time.time() + 6.0
                last = {}
                while time.time() < deadline:
                    _, raw = _http_request(f"{base2}/api/sessions/{sid}")
                    last = json.loads(raw)
                    if last["status"] == target:
                        return last
                    time.sleep(0.03)
                self.fail(f"Timed out waiting for {sid} == {target!r}; got {last}")

            done_edge = wait_status2(sid_edge, "completed")
            done_zero = wait_status2(sid_zero, "completed")
            self.assertEqual(done_edge["result"]["method_name"], "EdgeCase")
            self.assertEqual(done_zero["result"]["method_name"], "ZeroCase")
            wait_status2(sid_retry, "awaiting_confirmation")

            # Batch summary reflects updated statuses
            st_bs, bs_body = _http_request(f"{base2}/api/batches/{bid}")
            self.assertEqual(st_bs, 200)
            counts = json.loads(bs_body)["counts"]
            self.assertEqual(counts["completed"], 2)
            self.assertEqual(counts["awaiting_human"], 1)
        finally:
            server2.shutdown()
            server2.server_close()
            state2.shutdown()


if __name__ == "__main__":
    unittest.main()
