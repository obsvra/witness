"""Phase 4 tests: Gemini & Anthropic Provider Batch API waves, local gate collection,
retry waves, cancellation/crash safety, CLI commands, and Web UI endpoints."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from types import SimpleNamespace

from witness.batch import create_batch, summarize_batch
from witness.build import BuildResult
from witness.cli import (
    batch_cancel_wave_command,
    batch_collect_command,
    batch_submit_command,
    batch_waves_command,
)
from witness.draft import DraftSpec
from witness.llm import StructuredRequest
from witness.provider_batch import (
    AnthropicBatchBackend,
    GeminiBatchBackend,
    ProviderBatchItem,
    ProviderBatchPollResult,
    ProviderBatchSubmission,
    cancel_batch_wave,
    collect_batch_wave,
    resolve_batch_provider,
    submit_batch_wave,
)
from witness.review import create_review_token
from witness.session import (
    STATUS_AWAITING_CONFIRMATION,
    STATUS_BATCH_WAITING,
    STATUS_COMPLETED,
    STATUS_DRAFTING,
    STATUS_LOCKED,
    STATUS_QUEUED,
    STATUS_READY_FOR_CRITIQUE,
    Respondent,
    SessionStore,
    record_decisions,
)
from witness.symbolic_critique import AttackExecutionResult, SymbolicAttack
from witness.syntax_gate import SyntaxCheckResult
from witness.testgen import TestGenResult
from witness.ui import WitnessUIState, create_server


def _shipping_spec_dict() -> dict:
    return {
        "method_name": "ComputeShippingFee",
        "parameters": [{"name": "orderTotal", "type": "int"}],
        "return_name": "fee",
        "return_type": "int",
        "requires": ["orderTotal >= 0"],
        "ensures": ["orderTotal >= 100 ==> fee == 0", "orderTotal < 100 ==> fee == 10"],
        "helper_functions": [],
        "datatypes": [],
    }


def _fake_gemini_client():
    """Minimal duck-typed google.genai.Client stub for GeminiBatchBackend."""
    created_jobs: list[dict] = []
    state = {"poll_count": 0}

    class _Batches:
        def create(self, *, model, src, config):
            created_jobs.append({"model": model, "src": src, "config": config})
            return SimpleNamespace(name="batches/gem_job_1", state="JOB_STATE_QUEUED")

        def get(self, *, name):
            state["poll_count"] += 1
            if state["poll_count"] == 1:
                return SimpleNamespace(name=name, state="JOB_STATE_RUNNING", dest=None, error=None)
            req_list = created_jobs[-1]["src"]
            inlined = [
                SimpleNamespace(
                    metadata=req.metadata,
                    error=None,
                    response=SimpleNamespace(
                        parsed=_shipping_spec_dict(),
                        text=None,
                        candidates=[],
                    ),
                )
                for req in req_list
            ]
            return SimpleNamespace(
                name=name,
                state="JOB_STATE_SUCCEEDED",
                dest=SimpleNamespace(inlined_responses=inlined),
                error=None,
            )

        def cancel(self, *, name):
            created_jobs.append({"cancelled": name})

    return SimpleNamespace(batches=_Batches()), created_jobs


def _fake_anthropic_client():
    """Minimal duck-typed anthropic.Anthropic stub for AnthropicBatchBackend."""
    created: list[dict] = []
    state = {"poll_count": 0}

    class _MessageBatches:
        def create(self, *, requests):
            created.append({"requests": list(requests)})
            return SimpleNamespace(id="msgbatch_123", processing_status="in_progress")

        def retrieve(self, batch_id):
            state["poll_count"] += 1
            if state["poll_count"] == 1:
                return SimpleNamespace(id=batch_id, processing_status="in_progress")
            return SimpleNamespace(id=batch_id, processing_status="ended")

        def results(self, batch_id):
            reqs = created[-1]["requests"]
            return [
                SimpleNamespace(
                    custom_id=r["custom_id"],
                    result=SimpleNamespace(
                        type="succeeded",
                        message=SimpleNamespace(
                            content=[SimpleNamespace(type="tool_use", input=_shipping_spec_dict())]
                        ),
                    ),
                )
                for r in reqs
            ]

        def cancel(self, batch_id):
            created.append({"cancelled": batch_id})

    return SimpleNamespace(messages=SimpleNamespace(batches=_MessageBatches())), created


class _ScriptedWaveBackend:
    """Deterministic multi-wave backend script for testing full Witness pipelines."""

    def __init__(self, provider: str = "gemini") -> None:
        self.provider = provider
        self.submissions: list[list[ProviderBatchItem]] = []
        self.cancelled: list[str] = []
        self.poll_script: list[ProviderBatchPollResult] = []

    def queue_poll(self, poll_res: ProviderBatchPollResult) -> None:
        self.poll_script.append(poll_res)

    def submit(self, items: list[ProviderBatchItem], *, display_name: str) -> ProviderBatchSubmission:
        self.submissions.append(list(items))
        return ProviderBatchSubmission(job_id=f"job_{len(self.submissions)}", provider_state="JOB_STATE_QUEUED")

    def poll(self, job_id: str, items: list[ProviderBatchItem]) -> ProviderBatchPollResult:
        assert self.poll_script, f"No scripted poll remaining for {job_id}"
        return self.poll_script.pop(0)

    def cancel(self, job_id: str) -> None:
        self.cancelled.append(job_id)


class TestProviderBackends(unittest.TestCase):
    def test_gemini_backend_submit_poll_cancel(self) -> None:
        client, recorded = _fake_gemini_client()
        backend = GeminiBatchBackend(client=client)
        item = ProviderBatchItem(
            custom_id="s1:draft:r1:a0",
            session_id="s1",
            kind="stage1_draft",
            request=StructuredRequest(
                system_prompt="Draft prompt",
                user_content="Compute shipping fee",
                tool_name="submit_draft_spec",
                tool_description="desc",
                json_schema={"type": "object"},
                model="gemini-4-neon",
                provider="gemini",
            ),
        )
        sub = backend.submit([item], display_name="witness-test")
        self.assertEqual(sub.job_id, "batches/gem_job_1")
        self.assertEqual(recorded[0]["model"], "gemini-4-neon")
        self.assertEqual(recorded[0]["src"][0].metadata["custom_id"], "s1:draft:r1:a0")

        p1 = backend.poll(sub.job_id, [item])
        self.assertEqual(p1.status, "running")
        p2 = backend.poll(sub.job_id, [item])
        self.assertEqual(p2.status, "succeeded")
        self.assertEqual(p2.results["s1:draft:r1:a0"]["method_name"], "ComputeShippingFee")

        backend.cancel(sub.job_id)
        self.assertEqual(recorded[-1]["cancelled"], "batches/gem_job_1")

    def test_anthropic_backend_submit_poll_cancel(self) -> None:
        client, recorded = _fake_anthropic_client()
        backend = AnthropicBatchBackend(client=client)
        item = ProviderBatchItem(
            custom_id="s1:draft:r1:a0",
            session_id="s1",
            kind="stage1_draft",
            request=StructuredRequest(
                system_prompt="Draft prompt",
                user_content="Compute shipping fee",
                tool_name="submit_draft_spec",
                tool_description="desc",
                json_schema={"type": "object"},
                model="claude-sonnet-5",
                provider="anthropic",
            ),
        )
        sub = backend.submit([item], display_name="witness-test")
        self.assertEqual(sub.job_id, "msgbatch_123")
        self.assertEqual(recorded[0]["requests"][0]["custom_id"], "s1:draft:r1:a0")
        self.assertEqual(recorded[0]["requests"][0]["params"]["tool_choice"]["name"], "submit_draft_spec")

        self.assertEqual(backend.poll(sub.job_id, [item]).status, "running")
        p2 = backend.poll(sub.job_id, [item])
        self.assertEqual(p2.status, "succeeded")
        self.assertEqual(p2.results["s1:draft:r1:a0"]["method_name"], "ComputeShippingFee")

        backend.cancel(sub.job_id)
        self.assertEqual(recorded[-1]["cancelled"], "msgbatch_123")

    def test_resolve_batch_provider_rejects_local(self) -> None:
        with self.assertRaises(ValueError):
            resolve_batch_provider("local")


class TestThreeWaveCloudPipeline(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="witness_phase4_wave_")
        self.repo_root = Path(self._tmp.name)
        self.store = SessionStore(self.repo_root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_full_three_wave_pipeline_and_crash_recovery(self) -> None:
        batch, sessions = create_batch(
            self.store,
            "overnight-shipping",
            ["Compute tiered shipping fee >= 100 free else 10"],
            defaults={"critique_mode": "hybrid", "export_tests": True, "build_targets": ["py"]},
        )
        sid = sessions[0].id
        backend = _ScriptedWaveBackend(provider="gemini")

        # --- Wave 1: Stage [1] draft ---
        w1 = submit_batch_wave(self.store, stage="auto", batch_id=batch.id, backend_impl=backend)
        self.assertEqual(w1.stage, "stage1_draft")
        self.assertEqual(self.store.load_session(sid).status, STATUS_BATCH_WAITING)

        # Crash recovery MUST preserve batch_waiting & ready_for_critique!
        s_draft = create_batch(self.store, "sync-one", ["temp"])[1][0]
        s_draft.status = STATUS_DRAFTING
        self.store.save_session(s_draft)
        recovered = self.store.recover_interrupted_sessions()
        self.assertEqual(recovered, 1)
        self.assertEqual(self.store.load_session(sid).status, STATUS_BATCH_WAITING)

        # Collect Wave 1 -> passes local syntax gate -> ready_for_critique
        cid1 = w1.items[0]["custom_id"]
        backend.queue_poll(
            ProviderBatchPollResult(
                status="running",
                provider_state="JOB_STATE_RUNNING",
            )
        )
        backend.queue_poll(
            ProviderBatchPollResult(
                status="succeeded",
                provider_state="JOB_STATE_SUCCEEDED",
                results={cid1: _shipping_spec_dict()},
            )
        )
        rep1 = collect_batch_wave(
            self.store,
            w1.id,
            backend_impl=backend,
            wait=True,
            poll_interval=0.0,
            sleep_fn=lambda _: None,
            syntax_checker=lambda _s: SyntaxCheckResult(passed=True),
        )
        self.assertEqual(rep1["status"], "collected")
        self.assertEqual(self.store.load_session(sid).status, STATUS_READY_FOR_CRITIQUE)

        # --- Wave 2: Stage [2] hybrid (symbolic + concrete in one wave) ---
        w2 = submit_batch_wave(self.store, stage="auto", batch_id=batch.id, backend_impl=backend)
        self.assertEqual(w2.stage, "stage2_critique")
        self.assertEqual({it["kind"] for it in w2.items}, {"stage2_symbolic", "stage2_concrete"})
        sym_cid = next(it["custom_id"] for it in w2.items if it["kind"] == "stage2_symbolic")
        conc_cid = next(it["custom_id"] for it in w2.items if it["kind"] == "stage2_concrete")

        backend.queue_poll(
            ProviderBatchPollResult(
                status="succeeded",
                provider_state="JOB_STATE_SUCCEEDED",
                results={
                    sym_cid: {
                        "attacks": [
                            {
                                "category": "B",
                                "attack_predicate": "orderTotal == 0 && fee == 10",
                                "spec_justification": "0 < 100",
                                "human_concern": "Zero-dollar order incurs $10 shipping fee.",
                                "severity": "substantive",
                            }
                        ]
                    },
                    conc_cid: {
                        "findings": [
                            {
                                "category": "A",
                                "inputs": {"orderTotal": "100"},
                                "output": "0",
                                "spec_justification": "orderTotal >= 100",
                                "human_concern": "Threshold $100 gets free shipping.",
                                "severity": "substantive",
                            }
                        ]
                    },
                },
            )
        )

        def _fake_exec_sym(s: DraftSpec, atk: SymbolicAttack) -> AttackExecutionResult:
            from witness.critique import Finding

            return AttackExecutionResult(
                attack=atk,
                status="attack_verified",
                finding=Finding(
                    category=atk.category,
                    inputs={"orderTotal": "0"},
                    output="10",
                    spec_justification=atk.spec_justification,
                    human_concern=atk.human_concern,
                    severity=atk.severity,
                    gate_passed=True,
                    gate_detail="symbolic Z3 witness",
                ),
            )

        def _fake_verify_conc(s: DraftSpec, f):
            from witness.critique import Finding

            return Finding(
                category=f.category,
                inputs=f.inputs,
                output=f.output,
                spec_justification=f.spec_justification,
                human_concern=f.human_concern,
                severity=f.severity,
                gate_passed=True,
                gate_detail="candidate passed",
            )

        rep2 = collect_batch_wave(
            self.store,
            w2.id,
            backend_impl=backend,
            symbolic_attack_executor=_fake_exec_sym,
            finding_verifier=_fake_verify_conc,
        )
        self.assertEqual(rep2["status"], "collected")
        sess_mid = self.store.load_session(sid)
        self.assertEqual(sess_mid.status, STATUS_AWAITING_CONFIRMATION)
        self.assertEqual(len(sess_mid.pending_findings), 2)

        # Human reviews inbox and accepts both findings -> LOCKED
        decisions = [{"finding_id": f["finding_id"], "verdict": "accept"} for f in sess_mid.pending_findings]
        sess_locked = record_decisions(
            self.store,
            sid,
            decisions,
            respondent=Respondent(id="kevin"),
            log_path=self.repo_root / "confirmations.jsonl",
        )
        self.assertEqual(sess_locked.status, STATUS_LOCKED)

        # --- Wave 3: Stage [6] proving ---
        w3 = submit_batch_wave(self.store, stage="auto", batch_id=batch.id, backend_impl=backend)
        self.assertEqual(w3.stage, "stage6_prove")
        cid3 = w3.items[0]["custom_id"]
        backend.queue_poll(
            ProviderBatchPollResult(
                status="succeeded",
                provider_state="JOB_STATE_SUCCEEDED",
                results={
                    cid3: {
                        "method_body": "  fee := if orderTotal >= 100 then 0 else 10;",
                        "additional_lemmas": [],
                    }
                },
            )
        )

        def _fake_testgen(dfy_path: Path, *, method_name=None, out_path: Path | None = None):
            assert out_path is not None
            out_path.write_text("// tests\n")
            return TestGenResult(success=True, mode="Block", method_name="ComputeShippingFee", test_count=2, out_path=out_path)

        def _fake_build(dfy_path: Path, *, target: str = "py", out_dir: Path | None = None, method_name=None):
            out = out_dir or (self.repo_root / "dist" / "verified")
            out.mkdir(parents=True, exist_ok=True)
            w = out / "compute_shipping_fee.py"
            w.write_text("# py\n")
            return BuildResult(success=True, target=target, method_name="ComputeShippingFee", out_dir=out, wrapper_path=w, artifact_dir=out)

        rep3 = collect_batch_wave(
            self.store,
            w3.id,
            backend_impl=backend,
            verify_impl_fn=lambda _src: (True, "verified"),
            testgen_fn=_fake_testgen,
            build_fn=_fake_build,
        )
        self.assertEqual(rep3["status"], "collected")
        done = self.store.load_session(sid)
        self.assertEqual(done.status, STATUS_COMPLETED)
        self.assertTrue((self.repo_root / "src" / "compute_shipping_fee.dfy").exists())

    def test_stage1_retry_wave_and_cancel_restore(self) -> None:
        batch, sessions = create_batch(
            self.store,
            "retry-batch",
            ["Compute shipping fee"],
        )
        sid = sessions[0].id
        backend = _ScriptedWaveBackend(provider="anthropic")

        # Attempt 1 fails local syntax gate -> restored to QUEUED with feedback
        w1 = submit_batch_wave(self.store, stage="stage1_draft", batch_id=batch.id, backend_impl=backend)
        backend.queue_poll(
            ProviderBatchPollResult(
                status="succeeded",
                provider_state="ended",
                results={w1.items[0]["custom_id"]: _shipping_spec_dict()},
            )
        )
        rep1 = collect_batch_wave(
            self.store,
            w1.id,
            backend_impl=backend,
            syntax_checker=lambda _s: SyntaxCheckResult(passed=False, unexpected_errors=["unresolved identifier: sum"]),
        )
        self.assertEqual(rep1["summary"]["retry_queued"], 1)
        s_retry = self.store.load_session(sid)
        self.assertEqual(s_retry.status, STATUS_QUEUED)
        self.assertEqual(s_retry.draft_attempt, 1)
        self.assertIn("unresolved identifier: sum", s_retry.last_draft_error or "")

        # Attempt 2 includes Gate error context; then test cancelling the wave restores QUEUED
        w2 = submit_batch_wave(self.store, stage="stage1_draft", batch_id=batch.id, backend_impl=backend)
        sent_req = backend.submissions[-1][0].request
        self.assertIn("unresolved identifier: sum", sent_req.user_content)

        cancelled = cancel_batch_wave(self.store, w2.id, backend_impl=backend)
        self.assertEqual(cancelled.status, "cancelled")
        self.assertEqual(self.store.load_session(sid).status, STATUS_QUEUED)
        self.assertIsNone(self.store.load_session(sid).active_wave_id)
        self.assertEqual(summarize_batch(self.store, batch)["counts"]["batch_waiting"], 0)

    def test_stage6_anti_cheat_retry_wave(self) -> None:
        _, sessions = create_batch(self.store, "prove-retry", ["Compute shipping fee"])
        s = sessions[0]
        s.current_spec = DraftSpec(**_shipping_spec_dict())
        s.lock_path = "specs/ComputeShippingFee.locked.json"
        s.status = STATUS_LOCKED
        self.store.save_session(s)

        backend = _ScriptedWaveBackend(provider="gemini")
        w1 = submit_batch_wave(self.store, stage="stage6_prove", backend_impl=backend)
        backend.queue_poll(
            ProviderBatchPollResult(
                status="succeeded",
                provider_state="JOB_STATE_SUCCEEDED",
                results={
                    w1.items[0]["custom_id"]: {
                        "method_body": "  assume false;\n  fee := 0;",
                        "additional_lemmas": [],
                    }
                },
            )
        )
        rep = collect_batch_wave(self.store, w1.id, backend_impl=backend, verify_impl_fn=lambda _src: (True, "ok"))
        self.assertEqual(rep["summary"]["retry_prove"], 1)
        updated = self.store.load_session(s.id)
        self.assertEqual(updated.status, STATUS_LOCKED)
        self.assertEqual(updated.prove_attempt, 1)
        self.assertIn("Anti-cheat rejected", updated.last_prove_error or "")

        w2 = submit_batch_wave(self.store, stage="stage6_prove", backend_impl=backend)
        self.assertIn("Anti-cheat rejected", backend.submissions[-1][0].request.user_content)


class TestPhase4CLIAndUI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="witness_phase4_ui_")
        self.repo_root = Path(self._tmp.name)
        self.backend = _ScriptedWaveBackend(provider="gemini")
        self.state = WitnessUIState(
            self.repo_root,
            auto_resume=False,
            batch_backend=self.backend,
        )
        self.server, _ = create_server(self.repo_root, port=0, state=self.state)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.state.shutdown()
        self.server.server_close()
        self._tmp.cleanup()

    def _req(self, path: str, *, method: str = "GET", body: dict | None = None, token: str | None = None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        headers = {"Content-Type": "application/json"}
        if token:
            headers["X-Witness-Review-Token"] = token
        req = urllib.request.Request(f"{self.base}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read().decode("utf-8"))

    def test_cli_submit_waves_collect_cancel(self) -> None:
        create_batch(self.state.store, "cli-wave", ["Compute shipping fee"])
        self.assertEqual(batch_submit_command("cli-wave", store=self.state.store, backend_impl=self.backend), 0)
        self.assertEqual(batch_waves_command(store=self.state.store), 0)
        wave = self.state.store.list_waves()[0]
        self.backend.queue_poll(
            ProviderBatchPollResult(
                status="running",
                provider_state="JOB_STATE_RUNNING",
            )
        )
        self.assertEqual(batch_collect_command(wave.id, store=self.state.store, backend_impl=self.backend), 0)
        self.assertEqual(batch_cancel_wave_command(wave.id, store=self.state.store, backend_impl=self.backend), 0)

    def test_ui_waves_routes_and_scoped_token_block(self) -> None:
        st, batch_snap = self._req(
            "/api/batches",
            method="POST",
            body={"name": "ui-waves", "requirements": ["Compute shipping fee"], "start_immediately": False},
        )
        self.assertEqual(st, 201)

        # Submit wave via HTTP
        st, wave_json = self._req("/api/waves/submit", method="POST", body={"stage": "auto", "batch_id": batch_snap["id"]})
        self.assertEqual(st, 201)
        wid = wave_json["id"]

        # List waves
        st, waves_list = self._req("/api/waves")
        self.assertEqual(st, 200)
        self.assertEqual(len(waves_list["waves"]), 1)

        # Scoped review token is blocked from /api/waves routes
        rtok = create_review_token(self.state.store, Respondent(id="alice", role="eng"))
        code, _ = self._req("/api/waves", token=rtok.token)
        self.assertEqual(code, 403)
        code2, _ = self._req("/api/waves/submit", method="POST", body={}, token=rtok.token)
        self.assertEqual(code2, 403)

        # Cancel wave via HTTP
        st, cancelled = self._req(f"/api/waves/{wid}/cancel", method="POST", body={})
        self.assertEqual(st, 200)
        self.assertEqual(cancelled["status"], "cancelled")
