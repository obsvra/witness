"""Phase 3 tests: multi-interviewee routing, quorum, conflict resolution,
review packets, and scoped review token enforcement."""

from __future__ import annotations

import json
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from witness.batch import create_batch, load_batch_toml, summarize_batch
from witness.cli import (
    batch_create_command,
    inbox_command,
    review_export_command,
    review_import_command,
    review_link_command,
    review_tokens_command,
)
from witness.converge import DraftCritiqueStepResult
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.lock import load_locked_spec
from witness.review import (
    create_review_token,
    export_review_packet,
    import_review_packet,
    list_review_tokens,
    revoke_review_token,
)
from witness.session import (
    STATUS_AWAITING_CONFIRMATION,
    STATUS_CONFLICT_RESOLUTION,
    STATUS_LOCKED,
    STATUS_QUEUED,
    DecisionRecord,
    GatePolicy,
    Respondent,
    SessionStore,
    advance_session_step,
    assigned_respondents_for_finding,
    can_resolve_conflict,
    create_session,
    evaluate_decision_gate,
    record_decisions,
    resolve_conflicts,
)
from witness.syntax_gate import SyntaxCheckResult
from witness.ui import WitnessUIState, create_server


def _sample_spec() -> DraftSpec:
    return DraftSpec(
        method_name="ComputeShippingFee",
        parameters=[{"name": "orderTotal", "type": "nat"}],
        return_name="fee",
        return_type="nat",
        requires=[],
        ensures=["orderTotal >= 100 ==> fee == 0", "orderTotal < 100 ==> fee == 10"],
    )


def _two_category_round(req: str, *, round_number: int, on_spec_ready=None, **kwargs):
    spec = _sample_spec()
    if on_spec_ready:
        on_spec_ready(round_number, spec, SyntaxCheckResult(passed=True))
    return DraftCritiqueStepResult(
        status="findings_ready",
        round_number=round_number,
        spec=spec,
        syntax_result=SyntaxCheckResult(passed=True),
        constraint_result=None,
        substantive_findings=[
            Finding(
                category="A",
                inputs={"orderTotal": "100"},
                output="0",
                spec_justification="orderTotal >= 100 ==> fee == 0",
                human_concern="Boundary $100 order gets free shipping.",
                gate_passed=True,
            ),
            Finding(
                category="B",
                inputs={"orderTotal": "0"},
                output="10",
                spec_justification="orderTotal < 100 ==> fee == 10",
                human_concern="Empty $0 cart is charged $10 shipping.",
                gate_passed=True,
            ),
        ],
    )


class TestRoutingAndGatePolicy(unittest.TestCase):
    def test_category_routing_and_clamped_quorum(self) -> None:
        alice = Respondent(id="alice", role="eng", categories=["A"])
        bob = Respondent(id="bob", role="legal", categories=["B", "C"])
        carol = Respondent(id="carol", role="legal", categories=["B", "C"])
        pol = GatePolicy(
            quorum=2,
            respondents=[alice, bob, carol],
            category_routing={"A": ["eng"], "B": ["bob", "carol"]},
            arbiter="kevin",
        )
        self.assertEqual(assigned_respondents_for_finding(pol, "A"), ["alice"])
        self.assertEqual(assigned_respondents_for_finding(pol, "B"), ["bob", "carol"])
        self.assertTrue(can_resolve_conflict(pol, "kevin"))
        self.assertFalse(can_resolve_conflict(pol, "bob"))

        # Category A has only 1 eligible respondent -> effective quorum clamps to 1
        # Category B requires 2 accepts; an oppose from carol creates conflict until arbiter resolves
        responses = [
            DecisionRecord(round=1, finding_id="fA", spec_hash="h1", respondent=alice, verdict="accept"),
            DecisionRecord(round=1, finding_id="fB", spec_hash="h1", respondent=bob, verdict="accept"),
            DecisionRecord(round=1, finding_id="fB", spec_hash="h1", respondent=carol, verdict="reject", note="Zero cart must be free"),
        ]
        ev = evaluate_decision_gate(
            1,
            "h1",
            ["fA", "fB"],
            responses,
            pol,
            finding_categories={"fA": "A", "fB": "B"},
        )
        self.assertEqual(ev.outcome, "conflict")
        self.assertEqual(ev.accepted_finding_ids, ["fA"])
        self.assertEqual(ev.conflict_finding_ids, ["fB"])

        # Arbiter accepts fB -> overrides conflict -> ready_to_lock
        kevin = Respondent(id="kevin", role="arbiter")
        resolved = evaluate_decision_gate(
            1,
            "h1",
            ["fA", "fB"],
            responses + [DecisionRecord(round=1, finding_id="fB", spec_hash="h1", respondent=kevin, verdict="accept", is_resolution=True)],
            pol,
            finding_categories={"fA": "A", "fB": "B"},
        )
        self.assertEqual(resolved.outcome, "ready_to_lock")
        self.assertEqual(resolved.accepted_finding_ids, ["fA", "fB"])


class TestMultiIntervieweeSessionAndToml(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="witness_phase3_sess_")
        self.repo_root = Path(self._tmp.name)
        self.store = SessionStore(self.repo_root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_load_batch_toml_with_respondents_and_routing(self) -> None:
        toml_path = self.repo_root / "batch.toml"
        toml_path.write_text(
            '[batch]\n'
            'name = "compliance-v1"\n'
            'quorum = 2\n'
            'arbiter = "kevin"\n'
            'lock_only = true\n\n'
            '[batch.routing]\n'
            'A = ["eng"]\n'
            'B = ["legal"]\n\n'
            '[[respondents]]\n'
            'id = "alice"\n'
            'role = "eng"\n'
            'categories = ["A"]\n\n'
            '[[respondents]]\n'
            'id = "bob"\n'
            'role = "legal"\n'
            'categories = ["B"]\n\n'
            '[[respondents]]\n'
            'id = "carol"\n'
            'role = "legal"\n'
            'categories = ["B"]\n\n'
            '[[items]]\n'
            'label = "Shipping"\n'
            'requirement = "Compute shipping fee"\n',
            encoding="utf-8",
        )
        b_name, defaults, items = load_batch_toml(toml_path)
        self.assertEqual(b_name, "compliance-v1")
        batch, sessions = create_batch(self.store, b_name, items, defaults=defaults)
        self.assertEqual(len(sessions), 1)
        pol = sessions[0].policy
        self.assertEqual(pol.quorum, 2)
        self.assertEqual(pol.arbiter, "kevin")
        self.assertEqual(assigned_respondents_for_finding(pol, "A"), ["alice"])
        self.assertEqual(assigned_respondents_for_finding(pol, "B"), ["bob", "carol"])
        summary = summarize_batch(self.store, batch)
        self.assertEqual(summary["counts"]["conflicts"], 0)

    def test_session_conflict_and_arbiter_resolution(self) -> None:
        pol = GatePolicy(
            quorum=2,
            respondents=[
                Respondent(id="alice", role="eng", categories=["A"]),
                Respondent(id="bob", role="legal", categories=["B"]),
                Respondent(id="carol", role="legal", categories=["B"]),
            ],
            arbiter="kevin",
        )
        sess = create_session(self.store, "Compute shipping fee", auto_prove=False, policy=pol)
        sess = advance_session_step(self.store, sess.id, round_fn=_two_category_round)
        self.assertEqual(sess.status, STATUS_AWAITING_CONFIRMATION)

        fid_a = sess.pending_findings[0]["finding_id"]
        fid_b = sess.pending_findings[1]["finding_id"]

        # Bob cannot vote on Category A (assigned to Alice only)
        with self.assertRaises(ValueError):
            record_decisions(
                self.store,
                sess.id,
                [{"finding_id": fid_a, "verdict": "accept"}],
                respondent=Respondent(id="bob"),
                allow_partial=True,
            )

        # Alice accepts A, Bob accepts B
        record_decisions(
            self.store,
            sess.id,
            [{"finding_id": fid_a, "verdict": "accept"}],
            respondent=Respondent(id="alice"),
            allow_partial=True,
        )
        sess = record_decisions(
            self.store,
            sess.id,
            [{"finding_id": fid_b, "verdict": "accept"}],
            respondent=Respondent(id="bob"),
            allow_partial=True,
        )
        self.assertEqual(sess.status, STATUS_AWAITING_CONFIRMATION)

        # Carol rejects B -> enters STATUS_CONFLICT_RESOLUTION
        sess = record_decisions(
            self.store,
            sess.id,
            [{"finding_id": fid_b, "verdict": "reject", "note": "$0 cart must be $0"}],
            respondent=Respondent(id="carol"),
            allow_partial=True,
        )
        self.assertEqual(sess.status, STATUS_CONFLICT_RESOLUTION)
        snap = sess.snapshot()
        self.assertEqual(len(snap["conflicts"]), 1)
        self.assertEqual(len(snap["conflicts"][0]["responses"]), 2)

        # Non-arbiter cannot resolve conflicts
        with self.assertRaises(PermissionError):
            resolve_conflicts(
                self.store,
                sess.id,
                [{"finding_id": fid_b, "verdict": "accept"}],
                arbiter=Respondent(id="bob"),
            )

        # Arbiter kevin resolves B -> accept -> locks spec
        sess = resolve_conflicts(
            self.store,
            sess.id,
            [{"finding_id": fid_b, "verdict": "accept", "note": "Keep $10 flat rule"}],
            arbiter=Respondent(id="kevin"),
        )
        self.assertEqual(sess.status, STATUS_LOCKED)
        self.assertIsNotNone(sess.lock_path)
        locked = load_locked_spec(self.repo_root / sess.lock_path)
        self.assertEqual(locked.finding_count, 2)
        decided_bys = {c.get("decided_by") for c in locked.confirmations}
        self.assertEqual(decided_bys, {"alice", "kevin"})


class TestReviewPacketsAndCLI(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="witness_phase3_pkt_")
        self.repo_root = Path(self._tmp.name)
        self.store = SessionStore(self.repo_root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_packet_export_import_and_stale_guard(self) -> None:
        pol = GatePolicy(
            quorum=2,
            respondents=[
                Respondent(id="alice", role="eng", categories=["A"]),
                Respondent(id="bob", role="legal", categories=["B"]),
                Respondent(id="carol", role="legal", categories=["B"]),
            ],
            arbiter="kevin",
        )
        sess = create_session(self.store, "Compute shipping fee", auto_prove=False, policy=pol)
        sess = advance_session_step(self.store, sess.id, round_fn=_two_category_round)

        pkt_bob_path = self.repo_root / "bob.packet.json"
        pkt_bob = export_review_packet(self.store, respondent_id="bob", out_path=pkt_bob_path)
        self.assertEqual(len(pkt_bob["sessions"]), 1)
        # Bob only receives Category B finding
        self.assertEqual([f["category"] for f in pkt_bob["sessions"][0]["findings"]], ["B"])

        # Bob fills verdict in offline packet and imports it
        pkt_bob["sessions"][0]["findings"][0]["verdict"] = "accept"
        rep1 = import_review_packet(self.store, pkt_bob)
        self.assertEqual(rep1.applied_decisions, 1)
        self.assertEqual(self.store.load_session(sess.id).status, STATUS_AWAITING_CONFIRMATION)

        # Stale spec_hash packet is skipped safely
        stale_pkt = json.loads(pkt_bob_path.read_text(encoding="utf-8"))
        stale_pkt["sessions"][0]["spec_hash"] = "0000stale"
        stale_pkt["sessions"][0]["findings"][0]["verdict"] = "reject"
        rep_stale = import_review_packet(self.store, stale_pkt, actor_override="carol")
        self.assertEqual(rep_stale.applied_decisions, 0)
        self.assertEqual(rep_stale.stale_skipped, [sess.id])

        # Carol imports a fresh reject packet -> conflict!
        pkt_carol = export_review_packet(self.store, respondent_id="carol")
        pkt_carol["sessions"][0]["findings"][0]["verdict"] = "reject"
        pkt_carol["sessions"][0]["findings"][0]["note"] = "Free at $0"
        rep2 = import_review_packet(self.store, pkt_carol)
        self.assertEqual(rep2.conflicts_triggered, [sess.id])
        self.assertEqual(self.store.load_session(sess.id).status, STATUS_CONFLICT_RESOLUTION)

    def test_cli_commands(self) -> None:
        rc = batch_create_command(
            ["Compute shipping fee"],
            name="team-batch",
            lock_only=True,
            quorum=2,
            respondents=["alice:eng:A", "bob:legal:B"],
            arbiter="kevin",
            routes=["A=eng", "B=legal"],
            repo_root=self.repo_root,
        )
        self.assertEqual(rc, 0)
        batch = self.store.load_batch("team-batch")
        self.assertIsNotNone(batch)
        sess = self.store.load_session(batch.session_ids[0])
        self.assertEqual(sess.policy.arbiter, "kevin")

        advance_session_step(self.store, sess.id, round_fn=_two_category_round)

        # Alice reviews only Category A via inbox --as alice
        prompts = iter(["a"])
        rc_in = inbox_command(batch.id, actor="alice", ask=lambda _: next(prompts), store=self.store)
        self.assertEqual(rc_in, 0)
        updated = self.store.load_session(sess.id)
        # Finding A accepted by alice; Finding B still pending Bob
        self.assertEqual(updated.status, STATUS_AWAITING_CONFIRMATION)

        # Export & import packet for Bob via CLI
        out_pkt = self.repo_root / "bob_cli.json"
        self.assertEqual(review_export_command(batch.id, out_path=out_pkt, actor="bob", store=self.store), 0)
        loaded = json.loads(out_pkt.read_text(encoding="utf-8"))
        loaded["sessions"][0]["findings"][0]["verdict"] = "accept"
        out_pkt.write_text(json.dumps(loaded), encoding="utf-8")
        self.assertEqual(review_import_command(out_pkt, actor="bob", store=self.store), 0)
        self.assertEqual(self.store.load_session(sess.id).status, STATUS_LOCKED)

        # Token creation / listing / revocation via CLI
        self.assertEqual(
            review_link_command(batch.id, actor="bob", role="legal", categories="B", store=self.store),
            0,
        )
        toks = list_review_tokens(self.store)
        self.assertEqual(len(toks), 1)
        self.assertEqual(review_tokens_command(revoke=toks[0].token, store=self.store), 0)
        self.assertEqual(len(list_review_tokens(self.store)), 0)


class TestScopedWebUIAndConflicts(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="witness_phase3_ui_")
        self.repo_root = Path(self._tmp.name)
        self.state = WitnessUIState(
            self.repo_root,
            round_fn=_two_category_round,
            auto_resume=False,
        )
        self.server, _ = create_server(self.repo_root, port=0, state=self.state)
        port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{port}"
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

    def test_scoped_token_isolation_anti_spoofing_and_conflict_resolve(self) -> None:
        st, batch_snap = self._req(
            "/api/batches",
            method="POST",
            body={
                "name": "ui-team",
                "requirements": ["Compute shipping fee"],
                "start_immediately": False,
                "defaults": {
                    "lock_only": True,
                    "quorum": 2,
                    "arbiter": "kevin",
                    "respondents": ["alice:eng:A", "bob:legal:B", "carol:legal:B"],
                },
            },
        )
        self.assertEqual(st, 201)
        sid = batch_snap["items"][0]["id"]
        advance_session_step(self.state.store, sid, round_fn=_two_category_round)

        # Create scoped token for Bob
        st, tok_bob = self._req(
            "/api/review/tokens",
            method="POST",
            body={"actor": "bob", "role": "legal", "categories": "B", "batch_id": batch_snap["id"]},
        )
        self.assertEqual(st, 201)
        bob_secret = tok_bob["token"]

        # Scoped token cannot access admin endpoints
        for admin_path in ("/api/batches", "/api/sessions", "/api/review/tokens"):
            code, _ = self._req(admin_path, token=bob_secret)
            self.assertEqual(code, 403)

        # Scoped context & session snapshot only expose Category B finding to Bob
        st, ctx = self._req("/api/review/context", token=bob_secret)
        self.assertEqual(st, 200)
        self.assertTrue(ctx["scoped"])
        self.assertEqual(ctx["inbox"]["items"][0]["pending_count"], 1)

        st, scoped_sess = self._req(f"/api/sessions/{sid}", token=bob_secret)
        self.assertEqual(st, 200)
        self.assertEqual([f["category"] for f in scoped_sess["pending_findings"]], ["B"])
        fid_b = scoped_sess["pending_findings"][0]["finding_id"]

        # Bob tries to spoof actor="alice" in body -> server forces respondent="bob"
        st, after_bob = self._req(
            f"/api/sessions/{sid}/decisions",
            method="POST",
            token=bob_secret,
            body={"actor": "alice", "decisions": [{"finding_id": fid_b, "verdict": "accept"}]},
        )
        self.assertEqual(st, 200)
        resp_actors = [r["respondent_id"] for r in after_bob["pending_findings"][0]["responses"]]
        self.assertEqual(resp_actors, ["bob"])

        # Carol opposes Bob via admin/team submission -> CONFLICT
        st, after_carol = self._req(
            f"/api/sessions/{sid}/decisions",
            method="POST",
            body={
                "actor": "carol",
                "allow_partial": True,
                "decisions": [{"finding_id": fid_b, "verdict": "reject", "note": "Make $0 free"}],
            },
        )
        self.assertEqual(st, 200)
        self.assertEqual(after_carol["status"], STATUS_CONFLICT_RESOLUTION)

        # Bob's scoped token cannot resolve conflicts
        st, err = self._req(
            f"/api/sessions/{sid}/resolve",
            method="POST",
            token=bob_secret,
            body={"resolutions": [{"finding_id": fid_b, "verdict": "accept"}]},
        )
        self.assertEqual(st, 403)

        # Arbiter Kevin resolves conflict -> returns to awaiting_confirmation (for Alice's Cat A)
        st, after_res = self._req(
            f"/api/sessions/{sid}/resolve",
            method="POST",
            body={
                "actor": "kevin",
                "resolutions": [{"finding_id": fid_b, "verdict": "reject", "note": "Redraft $0 rule"}],
            },
        )
        self.assertEqual(st, 200)
        self.assertEqual(after_res["status"], STATUS_AWAITING_CONFIRMATION)

        # Revoke Bob's token -> 401
        st, rev = self._req(f"/api/review/tokens/{bob_secret}/revoke", method="POST", body={})
        self.assertEqual(st, 200)
        self.assertTrue(rev["revoked"])
        st, _ = self._req("/api/review/context", token=bob_secret)
        self.assertEqual(st, 401)
