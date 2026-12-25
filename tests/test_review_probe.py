"""Stdlib unittest suite for User Harness Phase C: presenter cache & live /api/review/probe sandbox."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path

from witness.converge import DraftCritiqueStepResult
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.presenter import clear_presentation_cache, present_finding_cached
from witness.probe import probe_draft_spec
from witness.review import create_review_token
from witness.session import Respondent, advance_session_step, create_session
from witness.syntax_gate import SyntaxCheckResult
from witness.ui import create_server


def _fee_spec() -> DraftSpec:
    return DraftSpec(
        method_name="ApplyFeeCap",
        parameters=[
            {"name": "requestedFee", "type": "nat"},
            {"name": "cap", "type": "nat"},
        ],
        return_name="actualFee",
        return_type="nat",
        requires=["cap >= 0"],
        ensures=[
            "actualFee <= requestedFee",
            "actualFee <= cap",
            "actualFee == requestedFee || actualFee == cap",
        ],
    )


def _fee_round(req, *, round_number=1, on_spec_ready=None, **_kwargs):
    spec = _fee_spec()
    syntax = SyntaxCheckResult(passed=True)
    if on_spec_ready is not None:
        on_spec_ready(round_number, spec, syntax)
    finding = Finding(
        category="B",
        inputs={"requestedFee": "500", "cap": "300"},
        output="300",
        spec_justification="capped",
        human_concern="Fee capped at 300.",
        gate_passed=True,
    )
    return DraftCritiqueStepResult(
        status="findings_ready",
        round_number=round_number,
        spec=spec,
        syntax_result=syntax,
        constraint_result=None,
        substantive_findings=[finding],
    )


def _http_json(url: str, *, body: dict, opener=None) -> tuple[int, dict]:
    req = urllib.request.Request(
        url,
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    op = opener or urllib.request.build_opener()
    try:
        with op.open(req, timeout=30) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


class TestReviewProbeAndPresenterCache(unittest.TestCase):
    def test_presenter_cache_returns_isolated_copies_and_preserves_literals(self) -> None:
        clear_presentation_cache()
        spec = _fee_spec()
        finding = Finding(
            category="B",
            inputs={"requestedFee": "500", "cap": "300"},
            output="300",
            spec_justification="capped",
            human_concern="Fee capped at 300.",
        )
        p1 = present_finding_cached(spec, finding, spec_hash="sh1", finding_id="f1", enabled=True)
        self.assertEqual(p1["output_row"]["value"], "300")
        p1["output_row"]["value"] = "MUTATED"
        p1["input_rows"][0]["value"] = "MUTATED"

        p2 = present_finding_cached(spec, finding, spec_hash="sh1", finding_id="f1", enabled=True)
        self.assertEqual(p2["output_row"]["value"], "300")
        self.assertEqual(p2["input_rows"][0]["value"], "500")

    def test_probe_draft_spec_pre_post_witness_and_injection_rejection(self) -> None:
        for mod_name in ("module_", "_dafny", "System_"):
            sys.modules.pop(mod_name, None)

        spec = _fee_spec()

        # 1. Negative nat input -> EXCLUDED_BY_PRECONDITION
        neg = probe_draft_spec(spec, {"requestedFee": "-5", "cap": "100"})
        self.assertEqual(neg.verdict, "EXCLUDED_BY_PRECONDITION")
        self.assertFalse(neg.precondition_holds)
        self.assertTrue(any("requestedFee >= 0" in c for c in neg.failed_clauses))

        # 2. Valid inputs + allowed expected output -> ALLOWED_BY_DRAFT
        ok = probe_draft_spec(spec, {"requestedFee": "500", "cap": "300"}, expected_output="300")
        self.assertEqual(ok.verdict, "ALLOWED_BY_DRAFT")
        self.assertTrue(ok.precondition_holds)
        self.assertTrue(ok.expected_output_allowed)

        # 3. Valid inputs + forbidden expected output -> FORBIDDEN_BY_DRAFT
        bad = probe_draft_spec(spec, {"requestedFee": "500", "cap": "300"}, expected_output="400")
        self.assertEqual(bad.verdict, "FORBIDDEN_BY_DRAFT")
        self.assertTrue(bad.precondition_holds)
        self.assertFalse(bad.expected_output_allowed)
        self.assertTrue(bad.failed_clauses)

        # 4. Valid inputs + omitted expected output -> Z3 witness sample_output
        wit = probe_draft_spec(spec, {"requestedFee": "500", "cap": "300"})
        self.assertEqual(wit.verdict, "PRECONDITION_SATISFIED")
        self.assertTrue(wit.precondition_holds)
        self.assertEqual(wit.sample_output, "300")
        self.assertIs(wit.output_unique, True)

        # 5. Injection payload rejected strictly before invoking Dafny
        with self.assertRaises(ValueError):
            probe_draft_spec(spec, {"requestedFee": "1; assume false;", "cap": "100"})

        # Subprocess isolation: no compiled Dafny module leaked into parent process
        self.assertNotIn("module_", sys.modules)
        self.assertNotIn("_dafny", sys.modules)

    def test_http_api_review_probe_scoped_token_isolation_and_read_only(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_probe_http_") as tmp:
            repo = Path(tmp)
            server, state = create_server(repo, host="127.0.0.1", port=0)
            port = server.server_address[1]
            base = f"http://127.0.0.1:{port}"
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                s1 = create_session(state.store, "Fee cap 1", label="Fee1")
                s2 = create_session(state.store, "Fee cap 2", label="Fee2")
                advance_session_step(state.store, s1.id, round_fn=_fee_round)
                advance_session_step(state.store, s2.id, round_fn=_fee_round)

                tok = create_review_token(state.store, Respondent(id="alice", role="reviewer"), session_ids=[s1.id])
                jar = CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
                st, _ = _http_json(f"{base}/api/review/session", body={"token": tok.token}, opener=opener)
                self.assertEqual(st, 200)

                # Allowed probe on s1
                st_ok, data_ok = _http_json(
                    f"{base}/api/review/probe",
                    body={"session_id": s1.id, "inputs": {"requestedFee": "200", "cap": "300"}, "expected_output": "200"},
                    opener=opener,
                )
                self.assertEqual(st_ok, 200)
                self.assertEqual(data_ok["verdict"], "ALLOWED_BY_DRAFT")

                # Out-of-scope session s2 -> 403 Forbidden
                st_forb, _ = _http_json(
                    f"{base}/api/review/probe",
                    body={"session_id": s2.id, "inputs": {"requestedFee": "200", "cap": "300"}},
                    opener=opener,
                )
                self.assertEqual(st_forb, 403)

                # Invalid literal -> 400 Bad Request
                st_bad, _ = _http_json(
                    f"{base}/api/review/probe",
                    body={"session_id": s1.id, "inputs": {"requestedFee": "1; assume false;", "cap": "300"}},
                    opener=opener,
                )
                self.assertEqual(st_bad, 400)

                # Strictly read-only: s1 untouched
                after = state.store.load_session(s1.id)
                assert after is not None
                self.assertEqual(after.status, "awaiting_confirmation")
                self.assertEqual(len(after.responses), 0)
            finally:
                server.shutdown()
                state.shutdown()
                server.server_close()


if __name__ == "__main__":
    unittest.main()
