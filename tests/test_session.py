"""Unit tests for durable async interview sessions (`witness/session.py`)."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from witness.build import BuildResult
from witness.converge import DraftCritiqueStepResult
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.implement import ImplementResult
from witness.lock import load_locked_spec
from witness.ontology import AmbiguityQuestion, OntologyModel
from witness.session import (
    STATUS_AWAITING_AMBIGUITIES,
    STATUS_AWAITING_CONFIRMATION,
    STATUS_AWAITING_RATIFICATION,
    STATUS_CANCELLED,
    STATUS_COMPLETED,
    STATUS_CRITIQUING,
    STATUS_DRAFTING,
    STATUS_FAILED,
    STATUS_LOCKED,
    STATUS_PROVING,
    STATUS_QUEUED,
    DecisionRecord,
    GatePolicy,
    Respondent,
    SessionStore,
    advance_session_step,
    cancel_session,
    create_session,
    evaluate_decision_gate,
    ratify_session,
    record_ambiguities,
    record_decisions,
    retry_session,
)
from witness.syntax_gate import SyntaxCheckResult
from witness.testgen import TestGenResult


def _shipping_spec(*, zero_free: bool = False) -> DraftSpec:
    ensures = (
        ["orderTotal >= 100 || orderTotal == 0 ==> fee == 0", "0 < orderTotal < 100 ==> fee == 10"]
        if zero_free
        else ["orderTotal >= 100 ==> fee == 0", "orderTotal < 100 ==> fee == 10"]
    )
    return DraftSpec(
        method_name="ComputeShippingFee",
        parameters=[{"name": "orderTotal", "type": "nat"}],
        return_name="fee",
        return_type="nat",
        requires=[],
        ensures=ensures,
    )


class TestEvaluateDecisionGate(unittest.TestCase):
    def test_multi_interviewee_quorum_defer_and_conflict(self) -> None:
        alice = Respondent(id="alice", role="eng")
        bob = Respondent(id="bob", role="finance")
        pol = GatePolicy(quorum=2)

        # Single approval is pending under quorum=2
        r1 = [DecisionRecord(round=1, finding_id="f1", spec_hash="h1", respondent=alice, verdict="accept")]
        ev = evaluate_decision_gate(1, "h1", ["f1"], r1, pol)
        self.assertEqual(ev.outcome, "pending")
        self.assertEqual(ev.pending_finding_ids, ["f1"])

        # Stale spec_hash response is ignored
        r_stale = r1 + [DecisionRecord(round=1, finding_id="f1", spec_hash="h0", respondent=bob, verdict="accept")]
        self.assertEqual(evaluate_decision_gate(1, "h1", ["f1"], r_stale, pol).outcome, "pending")

        # Quorum=2 achieved
        r_quorum = r1 + [DecisionRecord(round=1, finding_id="f1", spec_hash="h1", respondent=bob, verdict="accept")]
        ev_ok = evaluate_decision_gate(1, "h1", ["f1"], r_quorum, pol)
        self.assertEqual(ev_ok.outcome, "ready_to_lock")
        self.assertEqual(ev_ok.accepted_finding_ids, ["f1"])

        # Disagreement (accept + reject) produces explicit conflict
        r_conflict = r1 + [
            DecisionRecord(round=1, finding_id="f1", spec_hash="h1", respondent=bob, verdict="reject", note="Charge $0")
        ]
        ev_conf = evaluate_decision_gate(1, "h1", ["f1"], r_conflict, pol)
        self.assertEqual(ev_conf.outcome, "conflict")
        self.assertEqual(ev_conf.conflict_finding_ids, ["f1"])

        # Defer holds gate pending
        r_defer = [
            DecisionRecord(round=1, finding_id="f1", spec_hash="h1", respondent=alice, verdict="accept"),
            DecisionRecord(round=1, finding_id="f1", spec_hash="h1", respondent=bob, verdict="defer"),
        ]
        ev_def = evaluate_decision_gate(1, "h1", ["f1"], r_defer, pol)
        self.assertEqual(ev_def.outcome, "pending")
        self.assertEqual(ev_def.deferred_finding_ids, ["f1"])


class TestDurableSessionLifecycle(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="witness_session_test_")
        self.repo_root = Path(self._tmp.name)
        self.store = SessionStore(self.repo_root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_recover_interrupted_sessions(self) -> None:
        s1 = create_session(self.store, "rule 1")
        s1.status = STATUS_DRAFTING
        self.store.save_session(s1)

        s2 = create_session(self.store, "rule 2")
        s2.status = STATUS_CRITIQUING
        self.store.save_session(s2)

        s3 = create_session(self.store, "rule 3")
        s3.status = STATUS_PROVING
        self.store.save_session(s3)

        s4 = create_session(self.store, "rule 4")
        s4.status = STATUS_AWAITING_CONFIRMATION
        self.store.save_session(s4)

        count = self.store.recover_interrupted_sessions()
        self.assertEqual(count, 3)
        self.assertEqual(self.store.load_session(s1.id).status, STATUS_QUEUED)
        self.assertEqual(self.store.load_session(s2.id).status, STATUS_QUEUED)
        self.assertEqual(self.store.load_session(s3.id).status, STATUS_LOCKED)
        self.assertEqual(self.store.load_session(s4.id).status, STATUS_AWAITING_CONFIRMATION)

    def test_multi_round_partial_defer_lock_and_prove(self) -> None:
        with patch.dict(os.environ, {"WITNESS_LOG_CONFIRMATIONS": "true"}):
            self._run_multi_round_partial_defer_lock_and_prove()

    def _run_multi_round_partial_defer_lock_and_prove(self) -> None:
        spec_r1 = _shipping_spec(zero_free=False)
        spec_r2 = _shipping_spec(zero_free=True)

        def fake_round(req: str, *, round_number: int, on_spec_ready=None, **kwargs):
            if round_number == 1:
                if on_spec_ready:
                    on_spec_ready(1, spec_r1, SyntaxCheckResult(passed=True))
                findings = [
                    Finding(
                        category="B",
                        inputs={"orderTotal": "0"},
                        output="10",
                        spec_justification="0 < 100",
                        human_concern="Empty $0 cart is charged $10 shipping.",
                        gate_passed=True,
                    ),
                    Finding(
                        category="A",
                        inputs={"orderTotal": "100"},
                        output="0",
                        spec_justification=">= 100",
                        human_concern="Boundary $100 gets free shipping.",
                        gate_passed=True,
                    ),
                ]
                return DraftCritiqueStepResult(
                    status="findings_ready",
                    round_number=1,
                    spec=spec_r1,
                    syntax_result=SyntaxCheckResult(passed=True),
                    constraint_result=None,
                    substantive_findings=findings,
                )
            if on_spec_ready:
                on_spec_ready(2, spec_r2, SyntaxCheckResult(passed=True))
            return DraftCritiqueStepResult(
                status="findings_ready",
                round_number=2,
                spec=spec_r2,
                syntax_result=SyntaxCheckResult(passed=True),
                constraint_result=None,
                substantive_findings=[
                    Finding(
                        category="A",
                        inputs={"orderTotal": "0"},
                        output="0",
                        spec_justification="0 ==> 0",
                        human_concern="Empty $0 cart is free.",
                        gate_passed=True,
                    )
                ],
            )

        def fake_implement(s: DraftSpec, **kwargs) -> ImplementResult:
            return ImplementResult(
                success=True,
                dfy_text=s.to_dafny().replace(
                    "// implementation goes here -- stage [6], not this stage",
                    "fee := if orderTotal >= 100 || orderTotal == 0 then 0 else 10;",
                ),
                attempts=1,
            )

        def fake_testgen(dfy_path: Path, *, method_name=None, out_path: Path | None = None):
            assert out_path is not None
            out_path.write_text("// tests\n")
            return TestGenResult(success=True, mode="Block", method_name="ComputeShippingFee", test_count=2, out_path=out_path)

        def fake_build(dfy_path: Path, *, target: str = "py", out_dir: Path | None = None, method_name=None):
            out = out_dir or (self.repo_root / "dist" / "verified")
            out.mkdir(parents=True, exist_ok=True)
            wrapper = out / "compute_shipping_fee.py"
            wrapper.write_text("# py\n")
            return BuildResult(
                success=True,
                target=target,
                method_name="ComputeShippingFee",
                out_dir=out,
                wrapper_path=wrapper,
                artifact_dir=out,
            )

        sess = create_session(self.store, "Compute shipping fee", build_targets=["py"])
        sess = advance_session_step(self.store, sess.id, round_fn=fake_round)
        self.assertEqual(sess.status, STATUS_AWAITING_CONFIRMATION)
        self.assertEqual(len(sess.pending_findings), 2)

        actor = Respondent(id="kevin")
        # Save partial decision + defer on item 0 — stays awaiting_confirmation
        fid0 = sess.pending_findings[0]["finding_id"]
        fid1 = sess.pending_findings[1]["finding_id"]
        sess = record_decisions(
            self.store,
            sess.id,
            [
                {"finding_id": fid0, "verdict": "defer"},
                {"finding_id": fid1, "verdict": "accept"},
            ],
            respondent=actor,
            surface="ui",
            allow_partial=True,
        )
        self.assertEqual(sess.status, STATUS_AWAITING_CONFIRMATION)
        snap = sess.snapshot()
        self.assertEqual(snap["pending_findings"][0]["verdict"], "defer")
        self.assertEqual(snap["pending_findings"][1]["verdict"], "accept")

        # Resolve deferred finding as reject -> queued for round 2
        sess = record_decisions(
            self.store,
            sess.id,
            [{"finding_id": fid0, "verdict": "reject", "note": "$0 must be free"}],
            respondent=actor,
            surface="ui",
            allow_partial=True,
        )
        self.assertEqual(sess.status, STATUS_QUEUED)

        # Round 2 compute
        sess = advance_session_step(self.store, sess.id, round_fn=fake_round)
        self.assertEqual(sess.status, STATUS_AWAITING_CONFIRMATION)
        self.assertEqual(sess.current_round, 2)

        # Accept round 2 finding -> locked
        sess = record_decisions(
            self.store,
            sess.id,
            [{"index": 0, "verdict": "accept"}],
            respondent=actor,
            surface="ui",
        )
        self.assertEqual(sess.status, STATUS_LOCKED)
        self.assertIsNotNone(sess.lock_path)

        locked = load_locked_spec(self.repo_root / sess.lock_path)
        self.assertEqual(locked.confirmed_by, "kevin")
        self.assertEqual(len(locked.confirmations), 2)
        self.assertEqual(locked.confirmations[0]["decided_by"], "kevin")
        self.assertTrue(locked.confirmations[0]["finding_id"].startswith("f_"))

        # Stage [6] prove step -> completed
        sess = advance_session_step(
            self.store,
            sess.id,
            implement_fn=fake_implement,
            testgen_fn=fake_testgen,
            build_fn=fake_build,
        )
        self.assertEqual(sess.status, STATUS_COMPLETED)
        self.assertEqual(sess.result["dfy_path"], "src/compute_shipping_fee.dfy")
        self.assertEqual(len(sess.result["exports"]), 1)

        # Verify confirmation log wrote ONLY inside temp repo_root
        log_file = self.repo_root / ".witness-logs" / "confirmations.jsonl"
        self.assertTrue(log_file.exists())
        records = [json.loads(line) for line in log_file.read_text().splitlines()]
        self.assertEqual(records[0]["decided_by"], "kevin")
        self.assertEqual(records[0]["surface"], "ui")

    def test_zero_finding_requires_explicit_ratification_and_supports_redraft(self) -> None:
        spec = _shipping_spec(zero_free=True)
        calls = {"round": 0}

        def zero_then_finding_round(req: str, *, round_number: int, **kwargs):
            calls["round"] = round_number
            return DraftCritiqueStepResult(
                status="zero_findings",
                round_number=round_number,
                spec=spec,
                syntax_result=SyntaxCheckResult(passed=True),
                constraint_result=None,
                substantive_findings=[],
            )

        sess = create_session(self.store, "Tiered shipping", auto_prove=False)
        sess = advance_session_step(self.store, sess.id, round_fn=zero_then_finding_round)
        self.assertEqual(sess.status, STATUS_AWAITING_RATIFICATION)
        self.assertIsNone(sess.lock_path)

        # Reject ratification with feedback -> queues redraft
        sess = ratify_session(
            self.store,
            sess.id,
            approve=False,
            note="Clarify $0 shipping explicitly",
            respondent=Respondent(id="kevin"),
        )
        self.assertEqual(sess.status, STATUS_QUEUED)

        sess = advance_session_step(self.store, sess.id, round_fn=zero_then_finding_round)
        self.assertEqual(calls["round"], 2)
        self.assertEqual(sess.status, STATUS_AWAITING_RATIFICATION)

        # Explicit approval locks (deferred proof because auto_prove=False -> stays locked)
        sess = ratify_session(
            self.store,
            sess.id,
            approve=True,
            respondent=Respondent(id="kevin"),
        )
        self.assertEqual(sess.status, STATUS_LOCKED)
        self.assertIsNotNone(sess.lock_path)

    def test_two_step_ontology_and_retry(self) -> None:
        def fake_ont(req: str, **kwargs):
            return (
                OntologyModel(
                    method_name="ComputeShippingFee",
                    parameters=[{"name": "orderTotal", "type": "nat"}],
                    return_name="fee",
                    return_type="nat",
                    ambiguity_questions=[
                        AmbiguityQuestion(
                            question_id="q0",
                            question="Free on $0?",
                            options=["yes", "no"],
                            default_assumption="yes",
                        )
                    ],
                ),
                SyntaxCheckResult(passed=True),
            )

        def fail_once_round(req: str, *, round_number: int, clarifications=None, **kwargs):
            self.assertEqual(clarifications, {"q0": "yes"})
            return DraftCritiqueStepResult(
                status="syntax_failed",
                round_number=round_number,
                spec=_shipping_spec(),
                syntax_result=SyntaxCheckResult(passed=False, unexpected_errors=["parse err"]),
                constraint_result=None,
                last_errors=["parse err"],
            )

        sess = create_session(self.store, "Shipping fee", two_step=True)
        sess = advance_session_step(self.store, sess.id, ontology_fn=fake_ont)
        self.assertEqual(sess.status, STATUS_AWAITING_AMBIGUITIES)

        sess = record_ambiguities(self.store, sess.id, {"q0": "yes"})
        self.assertEqual(sess.status, STATUS_QUEUED)

        sess = advance_session_step(self.store, sess.id, round_fn=fail_once_round)
        self.assertEqual(sess.status, STATUS_FAILED)
        self.assertEqual(sess.failure_status, "syntax_failed")

        sess = retry_session(self.store, sess.id)
        self.assertEqual(sess.status, STATUS_QUEUED)
        self.assertEqual(sess.current_round, 0)

        sess = cancel_session(self.store, sess.id)
        self.assertEqual(sess.status, STATUS_CANCELLED)


if __name__ == "__main__":
    unittest.main()
