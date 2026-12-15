"""Regression tests for Launch-Night trust, CI, anti-cheat, CSRF, and logging fixes."""

from __future__ import annotations

import threading
import urllib.error
import urllib.request
from pathlib import Path

from witness.build import build_verified
from witness.draft import DraftSpec
from witness.implement import implement_and_verify
from witness.lock import draft_spec_from_locked, load_locked_spec
from witness.sanity_gate import check_anti_cheat, run_dafny_audit
from witness.syntax_gate import check_draft_syntax
from witness.ui import create_server
from witness.verifier import verify

REPO_ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------------------
# 1. Anti-cheat & `dafny audit` bypass regressions
# ---------------------------------------------------------------------------

_AXIOM_BYPASS_DFY = """\
@Axiom
lemma Trust() ensures false

method ApplyFeeCap(requestedFee: int, cap: int) returns (actualFee: int)
  requires requestedFee >= 0
  requires cap >= 0
  ensures actualFee <= cap
  ensures actualFee >= 0
{
  Trust();
  actualFee := requestedFee;
}
"""

_CHAR_LITERAL_TRICK_DFY = """\
method Foo(x: int) returns (y: int)
  ensures y > x
{
  var c := '"'; assume false; var d := '"';
  y := x;
}
"""


def test_anti_cheat_and_dafny_audit_catch_bypasses(tmp_path: Path):
    # @Axiom bypass caught by regex, dafny audit, verify(), and build_verified()
    ac = check_anti_cheat(_AXIOM_BYPASS_DFY)
    assert ac.passed is False

    dfy_file = tmp_path / "ApplyFeeCap.dfy"
    dfy_file.write_text(_AXIOM_BYPASS_DFY)
    aud = run_dafny_audit(dfy_file)
    assert aud.passed is False

    ver = verify(dfy_file)
    assert ver.passed is False

    built = build_verified(dfy_file, target="py", out_dir=tmp_path / "dist")
    assert built.success is False

    # Char-literal hiding must NOT mask assume false
    ac_char = check_anti_cheat(_CHAR_LITERAL_TRICK_DFY)
    assert ac_char.passed is False

    # Other bypass syntax variants
    for snippet in (
        "@Verify(false)\nmethod M() ensures false { }",
        "method {:verify (false)} M() ensures false { }",
        "@VerifyOnly\nmethod Helper() { }",
        "method {:only} Helper() { }",
        "method M() { var x' := 1; assert x' == 1; }\nlemma Boom() ensures false",
    ):
        res_ac = check_anti_cheat(snippet)
        tmp_f = tmp_path / "variant.dfy"
        tmp_f.write_text(snippet)
        res_ver = verify(tmp_f)
        assert (not res_ac.passed) or (not res_ver.passed), snippet


def test_verify_blocks_inline_assume_axiom(tmp_path: Path):
    f = tmp_path / "AssumeAxiom.dfy"
    f.write_text("method Bad(x: int) returns (y: int) ensures y > x { assume {:axiom} false; y := x; }\n")
    res = verify(f)
    assert res.passed is False


def test_syntax_gate_and_implement_reject_axiom_bypass(monkeypatch):
    spec = DraftSpec(
        method_name="AddOne",
        parameters=[{"name": "x", "type": "int"}],
        return_name="y",
        return_type="int",
        requires=["x >= 0"],
        ensures=["y > x"],
        helper_functions=[{"name": "Boom", "dafny_code": "@Axiom\nlemma Boom() ensures false"}],
    )
    syn = check_draft_syntax(spec)
    assert syn.passed is False

    # Mock LLM proposing @Axiom lemma in implement_and_verify
    clean_spec = DraftSpec(
        method_name="AddOne",
        parameters=[{"name": "x", "type": "int"}],
        return_name="y",
        return_type="int",
        requires=["x >= 0"],
        ensures=["y > x"],
    )
    monkeypatch.setattr(
        "witness.implement._generate_candidate",
        lambda *a, **kw: (
            "Boom();\n  y := x;",
            [{"name": "Boom", "dafny_code": "@Axiom\nlemma Boom() ensures false"}],
        ),
    )
    imp = implement_and_verify(clean_spec, max_attempts=1)
    assert imp.success is False


# ---------------------------------------------------------------------------
# 2. Local UI CSRF / Host / Content-Type guard
# ---------------------------------------------------------------------------

def _raw_http(url: str, *, method: str = "GET", headers: dict[str, str] | None = None, data: bytes | None = None):
    req = urllib.request.Request(url, data=data, headers=headers or {}, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8")


def test_ui_rejects_cross_origin_bad_host_and_non_json_post(tmp_path: Path):
    server, _state = create_server(tmp_path, host="127.0.0.1", port=0)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    base = f"http://127.0.0.1:{port}"
    try:
        # Cross-origin text/plain POST -> 403
        st, _ = _raw_http(
            f"{base}/api/repo/verify",
            method="POST",
            headers={"Origin": "https://evil.example", "Content-Type": "text/plain"},
            data=b"{}",
        )
        assert st == 403

        # Same-host text/plain POST without Origin -> 415
        st_ct, _ = _raw_http(
            f"{base}/api/sessions",
            method="POST",
            headers={"Content-Type": "text/plain"},
            data=b'{"requirement":"test"}',
        )
        assert st_ct == 415

        # DNS rebinding Host header on GET /api/health -> 403
        st_host, _ = _raw_http(
            f"{base}/api/health",
            method="GET",
            headers={"Host": f"evil.example:{port}"},
        )
        assert st_host == 403

        # Valid same-origin JSON POST passes gate into handler validation (400 Missing dfy_path)
        st_ok, _ = _raw_http(
            f"{base}/api/repo/build",
            method="POST",
            headers={"Origin": base, "Content-Type": "application/json"},
            data=b"{}",
        )
        assert st_ok == 400
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# 3. CI workflow pipefail & SplitPayment lock alignment
# ---------------------------------------------------------------------------

def test_ci_workflow_preserves_verify_exit_code():
    yml = (REPO_ROOT / ".github" / "workflows" / "witness-verify.yml").read_text()
    assert "pipefail" in yml or "PIPESTATUS[0]" in yml


def test_split_payment_lock_matches_implementation():
    lock_path = REPO_ROOT / "specs" / "SplitPayment.locked.json"
    locked = load_locked_spec(lock_path)
    spec = draft_spec_from_locked(locked)
    assert spec is not None
    assert spec.method_name == "SplitPayment"
    assert [p["name"] for p in spec.parameters] == ["totalCents", "numRecipients"]
    assert "SumSeq(shares) == totalCents" in spec.ensures
