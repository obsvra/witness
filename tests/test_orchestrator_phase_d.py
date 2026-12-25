"""Stdlib unittest suite for User Harness Phase D: overview matrix, deferred feed, conflicts & webhooks."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

from witness.converge import DraftCritiqueStepResult
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.review import build_orchestrator_overview, create_review_token
from witness.session import (
    STATUS_CONFLICT_RESOLUTION,
    GatePolicy,
    Respondent,
    SessionStore,
    advance_session_step,
    create_session,
    record_decisions,
)
from witness.syntax_gate import SyntaxCheckResult
from witness.ui import create_server
from witness.webhooks import emit_webhook_event, verify_webhook_signature


def _sample_spec() -> DraftSpec:
    return DraftSpec(
        method_name="ApplyPercentageFee",
        parameters=[
            {"name": "orderAmount", "type": "int"},
            {"name": "rateBps", "type": "int"},
        ],
        return_name="fee",
        return_type="int",
        requires=["orderAmount >= 0", "rateBps >= 0"],
        ensures=["fee >= 0"],
    )


def _two_finding_round(req, *, round_number=1, on_spec_ready=None, **_kwargs):
    spec = _sample_spec()
    syntax = SyntaxCheckResult(passed=True)
    if on_spec_ready is not None:
        on_spec_ready(round_number, spec, syntax)
    findings = [
        Finding(
            category="A",
            inputs={"orderAmount": "100", "rateBps": "333"},
            output="3",
            spec_justification="truncates",
            human_concern="Truncates 3.33 cents down to 3.",
            gate_passed=True,
        ),
        Finding(
            category="B",
            inputs={"orderAmount": "0", "rateBps": "500"},
            output="0",
            spec_justification="zero",
            human_concern="Zero order gives zero fee.",
            gate_passed=True,
        ),
    ]
    return DraftCritiqueStepResult(
        status="findings_ready",
        round_number=round_number,
        spec=spec,
        syntax_result=syntax,
        constraint_result=None,
        substantive_findings=findings,
    )


def _seed_conflict_session(repo: Path) -> tuple[SessionStore, str, str, str]:
    store = SessionStore(repo)
    policy = GatePolicy(
        quorum=2,
        respondents=[
            Respondent(id="alice", role="eng", display_name="Alice"),
            Respondent(id="bob", role="legal", display_name="Bob"),
        ],
        arbiter="alice",
    )
    sess = create_session(store, "Apply percentage fee", label="ApplyPercentageFee", policy=policy)
    advance_session_step(store, sess.id, round_fn=_two_finding_round)
    live = store.load_session(sess.id)
    assert live is not None
    f0 = live.pending_findings[0]["finding_id"]
    f1 = live.pending_findings[1]["finding_id"]

    with patch.dict(os.environ, {"WITNESS_LOG_CONFIRMATIONS": "false"}):
        record_decisions(
            store,
            sess.id,
            [
                {"finding_id": f0, "verdict": "accept"},
                {
                    "finding_id": f1,
                    "verdict": "defer",
                    "reason_code": "needs_other_owner",
                    "note": "Need finance sign-off",
                },
            ],
            respondent=Respondent(id="alice", role="eng", display_name="Alice"),
        )
        updated = record_decisions(
            store,
            sess.id,
            [
                {
                    "finding_id": f0,
                    "verdict": "reject",
                    "reason_code": "wrong_rounding",
                    "note": "Round up",
                }
            ],
            respondent=Respondent(id="bob", role="legal", display_name="Bob"),
            allow_partial=True,
        )
    assert updated.status == STATUS_CONFLICT_RESOLUTION
    return store, sess.id, f0, f1


class TestOrchestratorPhaseD(unittest.TestCase):
    def test_orchestrator_overview_matrix_deferred_feed_and_side_by_side_conflicts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_phase_d_") as tmp:
            store, sid, f0, f1 = _seed_conflict_session(Path(tmp))
            ov = build_orchestrator_overview(store)

            self.assertEqual(ov["counts"]["stakeholders"], 2)
            self.assertEqual(ov["counts"]["deferred"], 1)
            self.assertEqual(ov["counts"]["conflicts"], 1)

            by_id = {r["respondent_id"]: r for r in ov["stakeholder_matrix"]}
            self.assertEqual(by_id["alice"]["assigned_total"], 2)
            self.assertEqual(by_id["alice"]["decided_count"], 2)
            self.assertEqual(by_id["alice"]["deferred_count"], 1)
            self.assertEqual(by_id["alice"]["pending_count"], 0)
            self.assertEqual(by_id["bob"]["assigned_total"], 2)
            self.assertEqual(by_id["bob"]["decided_count"], 1)
            self.assertEqual(by_id["bob"]["pending_count"], 1)

            dfd = ov["deferred_feed"][0]
            self.assertEqual(dfd["session_id"], sid)
            self.assertEqual(dfd["finding_id"], f1)
            self.assertEqual(dfd["reason_code"], "needs_other_owner")
            self.assertEqual(dfd["note"], "Need finance sign-off")

            conf = ov["conflicts_feed"][0]
            self.assertEqual(conf["finding_id"], f0)
            self.assertEqual(conf["arbiter"], "alice")
            self.assertEqual([v["respondent_id"] for v in conf["accept_votes"]], ["alice"])
            self.assertEqual([v["respondent_id"] for v in conf["reject_votes"]], ["bob"])

    def test_http_overview_route_owner_vs_scoped_token(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_phase_d_http_") as tmp:
            repo = Path(tmp)
            _seed_conflict_session(repo)
            server, state = create_server(repo, host="127.0.0.1", port=0)
            port = server.server_address[1]
            base = f"http://127.0.0.1:{port}"
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                # Owner gets 200 OK
                with urllib.request.urlopen(f"{base}/api/review/overview") as resp:
                    self.assertEqual(resp.status, 200)
                    data = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(data["counts"]["conflicts"], 1)
                    self.assertEqual(data["counts"]["deferred"], 1)

                # Scoped review token gets 403 Forbidden
                tok = create_review_token(state.store, Respondent(id="bob", role="legal"))
                jar = CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
                req = urllib.request.Request(
                    f"{base}/api/review/session",
                    data=json.dumps({"token": tok.token}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with opener.open(req) as resp:
                    self.assertEqual(resp.status, 200)
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    opener.open(f"{base}/api/review/overview")
                self.assertEqual(ctx.exception.code, 403)
            finally:
                server.shutdown()
                state.shutdown()
                server.server_close()

    def test_webhook_hmac_signature_delivery_filter_and_fail_soft(self) -> None:
        received: list[tuple[str, str, bytes]] = []

        class _HookHandler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                raw = self.rfile.read(length)
                received.append(
                    (
                        str(self.headers.get("X-Witness-Event") or ""),
                        str(self.headers.get("X-Witness-Signature-256") or ""),
                        raw,
                    )
                )
                self.send_response(200)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:  # noqa: A002
                return

        srv = HTTPServer(("127.0.0.1", 0), _HookHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            url = f"http://127.0.0.1:{port}/hook"

            # Disabled when URL unset
            with patch.dict(os.environ, {}, clear=False):
                os.environ.pop("WITNESS_WEBHOOK_URL", None)
                self.assertFalse(emit_webhook_event("session.locked", {"id": "1"}, async_send=False))
            self.assertEqual(len(received), 0)

            # Event allowlist filters out non-matching event
            self.assertFalse(
                emit_webhook_event(
                    "session.conflict_resolution",
                    {"session_id": "s1"},
                    url=url,
                    secret="top-secret",
                    allowed_events="session.locked",
                    async_send=False,
                )
            )
            self.assertEqual(len(received), 0)

            # Valid delivery + HMAC-SHA256 verification
            ok = emit_webhook_event(
                "session.conflict_resolution",
                {"session_id": "s1"},
                url=url,
                secret="top-secret",
                async_send=False,
            )
            self.assertTrue(ok)
            self.assertEqual(len(received), 1)
            ev, sig_hdr, raw_body = received[0]
            self.assertEqual(ev, "session.conflict_resolution")
            self.assertTrue(verify_webhook_signature(raw_body, sig_hdr, "top-secret"))
            self.assertFalse(verify_webhook_signature(raw_body, sig_hdr, "wrong-secret"))
            self.assertFalse(verify_webhook_signature(raw_body + b" ", sig_hdr, "top-secret"))
        finally:
            srv.shutdown()
            srv.server_close()
            t.join(timeout=2)

        # Unreachable endpoint fails soft (no exception)
        self.assertFalse(
            emit_webhook_event(
                "session.failed",
                {"session_id": "s1"},
                url=f"http://127.0.0.1:{port}/closed",
                async_send=False,
                timeout=1.0,
            )
        )


if __name__ == "__main__":
    unittest.main()
