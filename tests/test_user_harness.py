"""Stdlib unittest suite for Phase A User Harness."""

from __future__ import annotations

import io
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from pathlib import Path
from unittest.mock import patch

from witness.cli import review_link_command, review_tokens_command
from witness.converge import DraftCritiqueStepResult
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.presenter import (
    build_ratification_examples,
    humanize_identifier,
    present_finding,
    presenter_enabled,
)
from witness.review import (
    ReviewToken,
    create_review_token,
    format_review_url,
    is_token_expired,
    resolve_review_token,
)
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


def _two_category_round(req, *, round_number=1, on_spec_ready=None, **_kwargs):
    spec = _sample_spec()
    syntax = SyntaxCheckResult(passed=True)
    if on_spec_ready is not None:
        on_spec_ready(round_number, spec, syntax)
    findings = [
        Finding(
            category="A",
            inputs={"orderAmount": "100", "rateBps": "333"},
            output="3",
            spec_justification="100 * 333 / 10000 == 3",
            human_concern="Integer division truncates 3.33 cents down to 3 cents.",
            gate_passed=True,
            gate_detail="ok",
        ),
        Finding(
            category="B",
            inputs={"orderAmount": "0", "rateBps": "500"},
            output="0",
            spec_justification="0 >= 0",
            human_concern="Zero-amount order yields zero fee.",
            gate_passed=True,
            gate_detail="ok",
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


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _http_raw(url: str, *, method: str = "GET", body: dict | None = None, opener=None, headers=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    op = opener or urllib.request.build_opener()
    try:
        with op.open(req, timeout=5) as resp:
            return resp.status, dict(resp.headers), resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read().decode("utf-8")


class TestUserHarness(unittest.TestCase):
    def test_humanize_identifier_and_presenter_opt_out(self) -> None:
        self.assertEqual(humanize_identifier("orderAmount"), "Order amount")
        self.assertEqual(humanize_identifier("rateBps"), "Rate (bps)")
        self.assertEqual(humanize_identifier("max_cap_usd"), "Max cap USD")

        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WITNESS_NO_PRESENTER", None)
            self.assertTrue(presenter_enabled())
            os.environ["WITNESS_NO_PRESENTER"] = "1"
            self.assertFalse(presenter_enabled())

    def test_present_finding_preserves_literal_values_and_supports_piggyback(self) -> None:
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WITNESS_NO_PRESENTER", None)
            spec = _sample_spec()
            f = Finding(
                category="A",
                inputs={"orderAmount": "100", "rateBps": "333"},
                output="3",
                spec_justification="truncation",
                human_concern="Rounds down to 3.",
                card_title="Small order fee rounds down to 3 cents",
                plain_summary="At 3.33%, a 100-cent order rounds down to 3 cents instead of 4.",
                accept_consequence="Permits floor rounding on fractional cent fees.",
            )
            pres = present_finding(spec, f)
            self.assertEqual(pres["presenter_mode"], "plain")
            self.assertEqual(pres["category_label"], "Potential Loophole")
            self.assertEqual(pres["card_title"], "Small order fee rounds down to 3 cents")
            self.assertTrue(pres["plain_summary"].startswith("At 3.33%"))
            self.assertEqual(pres["accept_consequence"], "Permits floor rounding on fractional cent fees.")
            self.assertEqual(
                pres["decision_question"],
                "Does returning 3 when order amount = 100 and rate (bps) = 333 match your intent?",
            )
            self.assertEqual(
                pres["input_rows"],
                [
                    {"name": "orderAmount", "label": "Order amount", "value": "100"},
                    {"name": "rateBps", "label": "Rate (bps)", "value": "333"},
                ],
            )
            self.assertEqual(pres["output_row"], {"name": "fee", "label": "Fee", "value": "3"})

            raw_pres = present_finding(spec, f, enabled=False)
            self.assertEqual(raw_pres["presenter_mode"], "raw")
            self.assertEqual(raw_pres["category_label"], "Category A")
            self.assertEqual(raw_pres["input_rows"][0]["label"], "orderAmount")
            self.assertEqual(
                raw_pres["decision_question"],
                "Does returning 3 when orderAmount = 100 and rateBps = 333 match your intent?",
            )

            cat_c = Finding(
                category="C",
                inputs={"orderAmount": "0"},
                output=None,
                spec_justification="requires orderAmount > 0",
                human_concern="Zero orders are excluded.",
            )
            c_pres = present_finding(spec, cat_c, enabled=True)
            self.assertEqual(
                c_pres["decision_question"],
                "Does excluding order amount = 0 from Apply percentage fee match your intent?",
            )
            self.assertIn("Yes keeps this scope restriction", c_pres["accept_consequence"])

            review_html = (Path(__file__).resolve().parent.parent / "witness" / "ui_static" / "review.html").read_text()
            self.assertIn('id="card-decision-question"', review_html)
            self.assertIn("Yes — Matches My Intent", review_html)
            self.assertIn("No — Change the Spec", review_html)

    def test_build_ratification_examples_extracts_accepted_cases(self) -> None:
        examples = build_ratification_examples(
            {"method_name": "ApplyPercentageFee"},
            [
                {
                    "round": 1,
                    "items": [
                        {
                            "accepted": True,
                            "headline": "Calling ApplyPercentageFee(orderAmount=0) returns 0",
                            "human_concern": "Zero order yields zero fee.",
                        },
                        {
                            "accepted": False,
                            "headline": "Calling ApplyPercentageFee(orderAmount=100) returns 3",
                            "human_concern": "Rounds down.",
                        },
                    ],
                }
            ],
        )
        self.assertEqual(len(examples), 1)
        self.assertTrue(examples[0]["headline"].endswith("returns 0"))

    def test_review_routes_redirect_cookie_auth_and_blind_voting(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            server, state = create_server(tmp_path, host="127.0.0.1", port=0)
            port = server.server_address[1]
            base = f"http://127.0.0.1:{port}"
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                policy = GatePolicy(
                    quorum=2,
                    respondents=[
                        Respondent(id="alice", role="eng"),
                        Respondent(id="bob", role="legal"),
                    ],
                    arbiter="alice",
                )
                sess = create_session(
                    state.store,
                    "Apply percentage fee",
                    label="ApplyPercentageFee",
                    policy=policy,
                )
                advance_session_step(state.store, sess.id, round_fn=_two_category_round)

                live = state.store.load_session(sess.id)
                assert live is not None
                fids = [f["finding_id"] for f in live.pending_findings]
                record_decisions(
                    state.store,
                    sess.id,
                    [
                        {"finding_id": fids[0], "verdict": "accept"},
                        {"finding_id": fids[1], "verdict": "accept"},
                    ],
                    respondent=Respondent(id="alice", role="eng"),
                    log_path=tmp_path / "conf.jsonl",
                )

                bob_tok = create_review_token(state.store, "bob:legal", session_ids=[sess.id], label="Legal signoff")
                self.assertTrue(format_review_url(bob_tok.token).endswith(f"/review?token={bob_tok.token}"))

                st, _, body_html = _http_raw(f"{base}/review")
                self.assertEqual(st, 200)
                self.assertIn("Witness Review", body_html)

                st, _, js_text = _http_raw(f"{base}/static/review.js")
                self.assertEqual(st, 200)
                self.assertIn("/api/review/session", js_text)

                st, _, css_text = _http_raw(f"{base}/static/review.css")
                self.assertEqual(st, 200)
                self.assertIn("--surface", css_text)

                no_redir = urllib.request.build_opener(_NoRedirect())
                st, hdrs, _ = _http_raw(f"{base}/?review_token={bob_tok.token}", opener=no_redir)
                self.assertEqual(st, 302)
                self.assertEqual(hdrs.get("Location"), f"/review?token={bob_tok.token}")

                cj = CookieJar()
                cookie_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
                st, hdrs, payload = _http_raw(
                    f"{base}/api/review/session",
                    method="POST",
                    body={"token": bob_tok.token},
                    opener=cookie_opener,
                )
                self.assertEqual(st, 200)
                ctx = json.loads(payload)
                self.assertTrue(ctx["scoped"])
                self.assertEqual(ctx["respondent"]["id"], "bob")
                self.assertTrue(ctx["blind_votes"])
                self.assertEqual(ctx["usage_count"], 1)
                self.assertIsNotNone(ctx["last_seen_at"])
                self.assertEqual(len(cj), 1)

                st, _, _ = _http_raw(f"{base}/api/batches", opener=cookie_opener)
                self.assertEqual(st, 403)

                st, _, snap_raw = _http_raw(f"{base}/api/sessions/{sess.id}", opener=cookie_opener)
                self.assertEqual(st, 200)
                snap = json.loads(snap_raw)
                self.assertEqual(len(snap["pending_findings"]), 2)
                for item in snap["pending_findings"]:
                    self.assertTrue(item["votes_blinded"])
                    self.assertEqual(item["other_votes_count"], 1)
                    self.assertEqual(item["responses"], [])
                    self.assertEqual(item["presentation"]["presenter_mode"], "plain")

                st, _, after_raw = _http_raw(
                    f"{base}/api/sessions/{sess.id}/decisions",
                    method="POST",
                    opener=cookie_opener,
                    body={
                        "decisions": [
                            {
                                "finding_id": fids[0],
                                "verdict": "reject",
                                "reason_code": "wrong_rounding",
                                "note": "Round up to 4 cents.",
                            },
                            {"finding_id": fids[1], "verdict": "accept"},
                        ]
                    },
                )
                self.assertEqual(st, 200)
                self.assertEqual(json.loads(after_raw)["status"], STATUS_CONFLICT_RESOLUTION)

                updated_sess = state.store.load_session(sess.id)
                assert updated_sess is not None
                bob_recs = [r for r in updated_sess.responses if r.respondent.id == "bob"]
                self.assertEqual(len(bob_recs), 2)
                self.assertEqual(bob_recs[0].reason_code, "wrong_rounding")

                st, _, _ = _http_raw(f"{base}/api/review/logout", method="POST", body={}, opener=cookie_opener)
                self.assertEqual(st, 200)
                st, _, after_out = _http_raw(f"{base}/api/review/context", opener=cookie_opener)
                self.assertEqual(st, 200)
                self.assertFalse(json.loads(after_out)["scoped"])
            finally:
                server.shutdown()
                state.shutdown()
                server.server_close()

    def test_expired_token_rejected_and_cli_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            server, state = create_server(tmp_path, host="127.0.0.1", port=0)
            port = server.server_address[1]
            base = f"http://127.0.0.1:{port}"
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                store = state.store
                past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat()
                exp_tok = ReviewToken(
                    token="wt_expired_test",
                    respondent=Respondent(id="eve", role="reviewer"),
                    expires_at=past,
                )
                tokens = store.load_review_tokens()
                tokens[exp_tok.token] = exp_tok.to_dict()
                store.save_review_tokens(tokens)

                self.assertTrue(is_token_expired(exp_tok))
                self.assertIsNone(resolve_review_token(store, exp_tok.token))

                st, _, _ = _http_raw(f"{base}/api/review/session", method="POST", body={"token": exp_tok.token})
                self.assertEqual(st, 401)
                st, _, _ = _http_raw(f"{base}/api/review/context", headers={"X-Witness-Review-Token": exp_tok.token})
                self.assertEqual(st, 401)

                buf = io.StringIO()
                with redirect_stdout(buf):
                    rc = review_link_command(
                        actor="dana",
                        role="compliance",
                        expires_days=14.0,
                        blind_votes=False,
                        label="Q4 Audit",
                        store=store,
                    )
                self.assertEqual(rc, 0)
                self.assertIn("/review?token=wt_", buf.getvalue())
                self.assertIn("Blind votes: no", buf.getvalue())

                buf2 = io.StringIO()
                with redirect_stdout(buf2):
                    rc2 = review_tokens_command(store=store)
                self.assertEqual(rc2, 0)
                self.assertIn("dana (compliance)", buf2.getvalue())
            finally:
                server.shutdown()
                state.shutdown()
                server.server_close()

    def test_owner_token_and_review_token_do_not_collide_and_relational_may_return(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            spec = DraftSpec(
                method_name="SplitPayment",
                parameters=[{"name": "totalCents", "type": "nat"}],
                return_name="shares",
                return_type="seq<nat>",
                requires=[],
                ensures=[],
            )
            rel_finding = Finding(
                category="A",
                inputs={"totalCents": "10"},
                output="[3, 3, 4]",
                spec_justification="relational",
                human_concern="Multiple allocations satisfy the rule.",
                output_unique=False,
            )
            pres = present_finding(spec, rel_finding, enabled=True)
            self.assertIn("may return [3, 3, 4]", pres["card_title"])
            self.assertEqual(
                pres["decision_question"],
                "Does allowing [3, 3, 4] when total cents = 10 match your intent?",
            )

            server, state = create_server(tmp_path, host="127.0.0.1", port=0, owner_token="secret-owner-123")
            port = server.server_address[1]
            base = f"http://127.0.0.1:{port}"
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                rtok = create_review_token(state.store, Respondent(id="alice", role="reviewer"))
                no_redir = urllib.request.build_opener(_NoRedirect())

                st, hdrs, _ = _http_raw(f"{base}/?token=secret-owner-123", opener=no_redir)
                self.assertEqual(st, 200)
                self.assertIn("witness_owner_token=secret-owner-123", hdrs.get("Set-Cookie", ""))

                st, hdrs, _ = _http_raw(f"{base}/?token={rtok.token}", opener=no_redir)
                self.assertEqual(st, 302)
                self.assertEqual(hdrs.get("Location"), f"/review?token={rtok.token}")

                jar = CookieJar()
                cookie_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
                st, _, body = _http_raw(
                    f"{base}/api/review/session",
                    method="POST",
                    body={"token": rtok.token},
                    opener=cookie_opener,
                )
                self.assertEqual(st, 200)
                self.assertTrue(json.loads(body)["scoped"])

                st, _, _ = _http_raw(f"{base}/api/batches")
                self.assertEqual(st, 401)
            finally:
                server.shutdown()
                state.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
