"""Tests for User Harness Phase B: offline single-file HTML export & checksummed import."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest.mock import patch

from witness.cli import review_export_command, review_import_command
from witness.converge import DraftCritiqueStepResult
from witness.critique import Finding
from witness.draft import DraftSpec
from witness.review import (
    compute_response_checksum,
    export_review_html,
    export_review_packet,
    import_review_packet,
)
from witness.session import (
    SessionStore,
    advance_session_step,
    create_session,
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
            spec_justification="100 * 333 / 10000 == 3",
            human_concern='Integer division truncates €3.33 — "exact" becomes 3.',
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


def _make_awaiting_session(repo_root: Path, requirement: str | None = None) -> tuple[SessionStore, str]:
    store = SessionStore(repo_root)
    req = requirement or 'Compute fee in €100 — "exact" </script><script>alert(1)</script>'
    sess = create_session(store, req, label="ApplyPercentageFee")
    sess = advance_session_step(store, sess.id, round_fn=_two_finding_round)
    return store, sess.id


def _extract_inline_js(html_text: str) -> str:
    # The second non-JSON <script> block holds the standalone offline JS.
    matches = re.findall(r"<script(?![^>]*type=\"application/json\")[^>]*>(.*?)</script>", html_text, flags=re.DOTALL)
    if not matches:
        raise AssertionError("No inline JS script tag found in offline HTML")
    return matches[-1]


class TestOfflineReviewHtml(unittest.TestCase):
    def test_zero_dependency_html_and_xss_escaping(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_offline_html_") as tmp:
            repo = Path(tmp)
            store, _sid = _make_awaiting_session(repo)
            out_html = repo / "review.html"
            packet, html_text = export_review_html(store, out_path=out_html)

            self.assertTrue(out_html.exists())
            self.assertEqual(out_html.read_text(encoding="utf-8"), html_text)
            self.assertTrue(packet["packet_sha256"])

            # Zero external assets (allow data: URIs and inline SVG namespaces)
            self.assertIsNone(re.search(r'<script[^>]+src=', html_text, flags=re.IGNORECASE))
            self.assertIsNone(re.search(r'<link[^>]+href=["\']https?://', html_text, flags=re.IGNORECASE))
            self.assertIsNone(re.search(r'url\(["\']?https?://', html_text, flags=re.IGNORECASE))

            # Inline style, packet JSON, and XSS-safe escaping
            self.assertIn("<style>", html_text)
            self.assertIn('id="witness-packet-data"', html_text)
            self.assertIn("<\\/script>", html_text)
            self.assertNotIn("</script><script>alert(1)</script>", html_text)

            # Phase A clarified review wording & pin checkbox present
            self.assertIn("match your intent?", html_text)
            self.assertIn("Yes — Matches My Intent", html_text)
            self.assertIn("No — Change the Spec", html_text)
            self.assertIn("Pin this exact output in the locked spec", html_text)

    def test_node_sha256_parity_roundtrip_and_tamper_rejection(self) -> None:
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js not available")

        with tempfile.TemporaryDirectory(prefix="witness_offline_rt_") as tmp:
            repo = Path(tmp)
            store, sid = _make_awaiting_session(repo)
            packet, html_text = export_review_html(store)
            js_code = _extract_inline_js(html_text)
            f0 = packet["sessions"][0]["findings"][0]["finding_id"]
            f1 = packet["sessions"][0]["findings"][1]["finding_id"]

            driver_js = js_code + "\n" + f"""
const pkt = {json.dumps(packet, ensure_ascii=False)};
const state = {{
  respondent: {{ id: "alice", display_name: "Alice — €", role: "legal" }},
  sessions: {{
    {json.dumps(sid)}: {{
      findings: {{
        {json.dumps(f0)}: {{ verdict: "accept", reason_code: null, note: "", pin: true }},
        {json.dumps(f1)}: {{ verdict: "reject", reason_code: "wrong_rounding", note: "Must round up to €101 — strict", pin: false }},
      }},
      answers: {{}},
      ratification: {{ approve: null, note: "" }},
    }},
  }},
}};
const finalized = globalThis.__witnessOffline.witnessFinalizeResponse(pkt, state);
console.log(JSON.stringify(finalized));
"""
            proc = subprocess.run([node, "-e", driver_js], capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
            response_packet = json.loads(proc.stdout.strip())

            # Pure-JS SHA-256 matches Python hashlib.sha256 byte-for-byte (including Unicode € and —).
            py_sha = compute_response_checksum(response_packet)
            self.assertEqual(response_packet["response_sha256"], py_sha)

            # Tampering with 1 character fails closed and leaves session unchanged.
            tampered = json.loads(json.dumps(response_packet))
            tampered["sessions"][0]["findings"][1]["note"] += "!"
            with self.assertRaisesRegex(ValueError, "checksum mismatch"):
                import_review_packet(store, tampered)
            self.assertEqual(len(store.load_session(sid).responses), 0)

            # Valid checksummed response imports cleanly with reason_code & pin preserved.
            with patch.dict(os.environ, {"WITNESS_LOG_CONFIRMATIONS": "false"}):
                report = import_review_packet(store, response_packet)
            self.assertEqual(report.applied_decisions, 2)
            self.assertEqual(report.errors, [])
            self.assertIn(sid, report.sessions_updated)

            updated = store.load_session(sid)
            assert updated is not None
            by_fid = {r.finding_id: r for r in updated.responses}
            self.assertEqual(by_fid[f0].verdict, "accept")
            self.assertTrue(by_fid[f0].pin)
            self.assertEqual(by_fid[f1].verdict, "reject")
            self.assertEqual(by_fid[f1].reason_code, "wrong_rounding")
            self.assertEqual(by_fid[f1].note, "Must round up to €101 — strict")

    def test_cli_export_html_and_import_and_ui_http_endpoints(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_offline_cli_") as tmp:
            repo = Path(tmp)
            store, sid = _make_awaiting_session(repo)

            # CLI explicit --format html and auto-detection by .html suffix
            out_explicit = repo / "deck.txt"
            self.assertEqual(
                review_export_command(sid, out_path=out_explicit, output_format="html", store=store),
                0,
            )
            self.assertIn("<!DOCTYPE html>", out_explicit.read_text(encoding="utf-8"))

            out_auto = repo / "deck.html"
            self.assertEqual(review_export_command(sid, out_path=out_auto, store=store), 0)
            self.assertIn("Witness <span class=\"brand-tag\">OFFLINE</span>", out_auto.read_text(encoding="utf-8"))

            # Build a checksummed response JSON and test CLI import + UI HTTP endpoints
            pkt = export_review_packet(store, target=sid)
            f0 = pkt["sessions"][0]["findings"][0]["finding_id"]
            pkt["respondent"] = {"id": "bob", "display_name": "Bob", "role": "owner"}
            pkt["sessions"][0]["findings"][0]["verdict"] = "accept"
            pkt["sessions"][0]["findings"][0]["pin"] = True
            pkt["response_sha256"] = compute_response_checksum(pkt)

            resp_path = repo / "resp.json"
            resp_path.write_text(json.dumps(pkt, indent=2), encoding="utf-8")

            # Live UI HTTP server test
            server, _state = create_server(repo, host="127.0.0.1", port=0)
            port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{port}"
                # GET /api/review/export?format=html
                with urllib.request.urlopen(f"{base}/api/review/export?format=html&target={sid}") as resp:
                    self.assertEqual(resp.status, 200)
                    self.assertIn("text/html", resp.headers.get("Content-Type", ""))
                    self.assertIn("attachment;", resp.headers.get("Content-Disposition", ""))
                    body = resp.read().decode("utf-8")
                    self.assertIn("witness-packet-data", body)

                # POST /api/review/import with tampered checksum -> 400
                bad = json.loads(json.dumps(pkt))
                bad["sessions"][0]["findings"][0]["pin"] = False
                bad_req = urllib.request.Request(
                    f"{base}/api/review/import",
                    data=json.dumps({"packet": bad}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(bad_req)
                self.assertEqual(ctx.exception.code, 400)

                # POST /api/review/import with valid checksum -> 200
                ok_req = urllib.request.Request(
                    f"{base}/api/review/import",
                    data=json.dumps({"packet": pkt}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                with patch.dict(os.environ, {"WITNESS_LOG_CONFIRMATIONS": "false"}):
                    with urllib.request.urlopen(ok_req) as resp:
                        self.assertEqual(resp.status, 200)
                        data = json.loads(resp.read().decode("utf-8"))
                        self.assertEqual(data["applied_decisions"], 1)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

            # CLI import also succeeds cleanly on valid checksummed response
            with patch.dict(os.environ, {"WITNESS_LOG_CONFIRMATIONS": "false"}):
                self.assertEqual(review_import_command(resp_path, store=store), 0)


if __name__ == "__main__":
    unittest.main()
