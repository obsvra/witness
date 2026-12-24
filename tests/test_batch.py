"""Unit tests for batch loading, priority scheduling, and CLI inbox (`witness/batch.py`, `witness/cli.py`)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from witness.batch import (
    add_items_to_batch,
    create_batch,
    load_batch_toml,
    load_triage_items,
    pick_next_work_items,
    run_batch_worker,
    summarize_batch,
)
from witness.cli import (
    batch_create_command,
    batch_status_command,
    draft_command,
    inbox_command,
)
from witness.confirm import ConfirmationResult, Decision
from witness.converge import DraftCritiqueStepResult
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.implement import ImplementResult
from witness.lock import lock_spec, write_locked_spec
from witness.session import (
    STATUS_AWAITING_CONFIRMATION,
    STATUS_AWAITING_RATIFICATION,
    STATUS_COMPLETED,
    STATUS_FAILED,
    STATUS_LOCKED,
    STATUS_QUEUED,
    Respondent,
    SessionStore,
    advance_session_step,
    create_session,
)
from witness.syntax_gate import SyntaxCheckResult


def _spec(name: str) -> DraftSpec:
    return DraftSpec(
        method_name=name,
        parameters=[{"name": "x", "type": "nat"}],
        return_name="y",
        return_type="nat",
        requires=[],
        ensures=["y == x"],
    )


class TestBatchLoadersAndScheduling(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="witness_batch_test_")
        self.repo_root = Path(self._tmp.name)
        self.store = SessionStore(self.repo_root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_load_batch_toml_and_triage_json(self) -> None:
        toml_path = self.repo_root / "batch.toml"
        toml_path.write_text(
            '[batch]\n'
            'name = "billing"\n'
            'critique_mode = "hybrid"\n'
            'lock_only = true\n'
            '\n'
            '[[items]]\n'
            'id = "fee_cap"\n'
            'requirement = "Apply fee cap"\n'
            '\n'
            '[[items]]\n'
            'id = "split_pay"\n'
            'requirement = "Split payment evenly"\n',
            encoding="utf-8",
        )
        name, defaults, items = load_batch_toml(toml_path)
        self.assertEqual(name, "billing")
        self.assertEqual(defaults["critique_mode"], "hybrid")
        self.assertFalse(defaults["auto_prove"])
        self.assertEqual(len(items), 2)

        batch, sessions = create_batch(self.store, name, items, defaults=defaults, source="toml")
        self.assertEqual(len(batch.session_ids), 2)
        self.assertEqual(sessions[0].label, "fee_cap")
        self.assertFalse(sessions[0].auto_prove)

        triage_path = self.repo_root / "triage.json"
        triage_path.write_text(
            json.dumps(
                {
                    "format_version": "1",
                    "original_requirement": "Checkout workflow",
                    "verifiable_core": [
                        {
                            "name": "ComputeDiscount",
                            "summary": "Calculate tier discount",
                            "requirement": "Pure discount calculation",
                            "rationale": "Deterministic",
                        }
                    ],
                    "unprovable_requirements": [{"name": "StripeAPI", "summary": "Charge", "boundary_contract": "HTTP", "rationale": "I/O"}],
                }
            ),
            encoding="utf-8",
        )
        t_name, t_items = load_triage_items(triage_path)
        self.assertEqual(t_name, "triage")
        self.assertEqual(len(t_items), 1)
        self.assertEqual(t_items[0]["label"], "ComputeDiscount")

    def test_human_gate_first_priority_and_failure_isolation(self) -> None:
        # Session 1: already locked & waiting for Stage [6]
        s_locked = create_session(
            self.store, "Already locked spec", label="LockedFn", export_tests=False, build_targets=[]
        )
        spec_locked = _spec("LockedFn")
        f_ok = Finding(category="A", inputs={"x": "0"}, output="0", spec_justification="x", human_concern="ok", gate_passed=True)
        locked_art = lock_spec(
            spec_locked,
            s_locked.requirement,
            ConfirmationResult(all_accepted=True, decisions=[Decision(finding=f_ok, accepted=True)]),
        )
        write_locked_spec(locked_art, specs_dir=self.repo_root / "specs")
        s_locked.current_spec = spec_locked
        s_locked.status = STATUS_LOCKED
        self.store.save_session(s_locked)

        # Session 2: queued for Stage [1]-[2] (should run BEFORE Session 1 Stage [6])
        s_queued = create_session(self.store, "Needs human gate", label="QueuedFn")

        # Session 3: triggers worker exception — must NOT crash Session 1 or 2
        s_boom = create_session(self.store, "BOOM", label="BoomFn")

        ordered = pick_next_work_items(self.store)
        self.assertEqual([s.id for s in ordered[:2]], [s_queued.id, s_boom.id])
        self.assertEqual(ordered[-1].id, s_locked.id)

        execution_order: list[str] = []

        def fake_round(req: str, *, round_number: int, **kwargs):
            execution_order.append(f"round:{req}")
            if req == "BOOM":
                raise RuntimeError("simulated LLM outage")
            return DraftCritiqueStepResult(
                status="findings_ready",
                round_number=round_number,
                spec=_spec("QueuedFn"),
                syntax_result=SyntaxCheckResult(passed=True),
                constraint_result=None,
                substantive_findings=[
                    Finding(category="B", inputs={"x": "0"}, output="0", spec_justification="id", human_concern="Zero input?", gate_passed=True)
                ],
            )

        def fake_implement(s: DraftSpec, **kwargs) -> ImplementResult:
            execution_order.append(f"prove:{s.method_name}")
            return ImplementResult(
                success=True,
                dfy_text=s.to_dafny().replace("// implementation goes here -- stage [6], not this stage", "y := x;"),
                attempts=1,
            )

        summary = run_batch_worker(
            self.store,
            concurrency=1,
            round_fn=fake_round,
            implement_fn=fake_implement,
        )
        # Verify queued rounds happened BEFORE Stage [6] proof of s_locked
        self.assertEqual(execution_order.index("round:Needs human gate") < execution_order.index("prove:LockedFn"), True)
        self.assertEqual(summary["counts"]["awaiting_human"], 1)
        self.assertEqual(summary["counts"]["completed"], 1)
        self.assertEqual(summary["counts"]["failed"], 1)
        self.assertEqual(self.store.load_session(s_queued.id).status, STATUS_AWAITING_CONFIRMATION)
        self.assertEqual(self.store.load_session(s_locked.id).status, STATUS_COMPLETED)
        self.assertEqual(self.store.load_session(s_boom.id).status, STATUS_FAILED)

    def test_lock_only_and_prove_only_worker_drain(self) -> None:
        batch, sessions = create_batch(
            self.store,
            "deferred-proof",
            [{"label": "PureFn", "requirement": "Identity fn"}],
            defaults={"auto_prove": False, "export_tests": False, "build_targets": []},
        )
        sess = sessions[0]
        spec = _spec("PureFn")
        locked = lock_spec(spec, sess.requirement, ConfirmationResult(all_accepted=True, decisions=[]))
        write_locked_spec(locked, specs_dir=self.repo_root / "specs")
        sess.current_spec = spec
        sess.lock_path = "specs/PureFn.locked.json"
        sess.status = STATUS_LOCKED
        self.store.save_session(sess)

        # Normal worker skips locked sessions when auto_prove=False
        self.assertEqual(pick_next_work_items(self.store, batch_id=batch.id, prove_only=False), [])

        # prove_only=True picks and completes them
        res = run_batch_worker(
            self.store,
            batch_id=batch.id,
            prove_only=True,
            implement_fn=lambda s, **kw: ImplementResult(success=True, dfy_text=s.to_dafny().replace("// implementation goes here -- stage [6], not this stage", "y := x;"), attempts=1),
        )
        self.assertEqual(res["counts"]["completed"], 1)
        self.assertEqual(self.store.load_session(sess.id).status, STATUS_COMPLETED)

    def test_cli_draft_async_batch_and_inbox(self) -> None:
        rc = draft_command(
            "Return x plus one",
            async_queue=True,
            batch_name="cli-batch",
            lock_only=True,
            repo_root=self.repo_root,
        )
        self.assertEqual(rc, 0)
        batch = self.store.load_batch("cli-batch")
        self.assertIsNotNone(batch)
        sid = batch.session_ids[0]

        spec = _spec("Inc")
        # Step 1: produce 1 finding -> awaiting_confirmation
        advance_session_step(
            self.store,
            sid,
            round_fn=lambda req, round_number, **kw: DraftCritiqueStepResult(
                status="findings_ready",
                round_number=round_number,
                spec=spec,
                syntax_result=SyntaxCheckResult(passed=True),
                constraint_result=None,
                substantive_findings=[
                    Finding(category="B", inputs={"x": "0"}, output="1", spec_justification="x+1", human_concern="x=0 gives 1", gate_passed=True)
                ],
            ),
        )

        # Scripted inbox interaction: view spec ('v'), defer ('d'), accept ('a') via second inbox pass
        answers_pass1 = iter(["v", "d"])
        rc_i1 = inbox_command(
            batch.id,
            actor="alice",
            ask=lambda _p: next(answers_pass1),
            store=self.store,
        )
        self.assertEqual(rc_i1, 0)
        self.assertEqual(self.store.load_session(sid).status, STATUS_AWAITING_CONFIRMATION)

        # Pass 2: accept deferred finding -> locks (status=locked because lock_only=True)
        answers_pass2 = iter(["a"])
        rc_i2 = inbox_command(
            batch.id,
            actor="alice",
            ask=lambda _p: next(answers_pass2),
            store=self.store,
        )
        self.assertEqual(rc_i2, 0)
        final_sess = self.store.load_session(sid)
        self.assertEqual(final_sess.status, STATUS_LOCKED)
        self.assertEqual(final_sess.ratified_by, "alice")

        # Status & batch create smoke
        self.assertEqual(batch_status_command(batch.id, output_format="json", repo_root=self.repo_root), 0)
        self.assertEqual(batch_create_command(["Second req"], name="b2", repo_root=self.repo_root), 0)


if __name__ == "__main__":
    unittest.main()
