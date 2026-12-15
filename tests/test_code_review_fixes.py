"""Regression tests for Pass 1 & Pass 2 code-review fixes (#1, #4–#8, cleanup)."""

from __future__ import annotations

import os
import stat
import sys
import tempfile
import threading
import tomllib
import unittest
import urllib.error
import urllib.request
from http.cookiejar import CookieJar
from pathlib import Path
from unittest.mock import patch

from witness.build import build_verified
from witness.bundle import build_jvm_bundle
from witness.cache import compute_hashes, get_or_verify
from witness.cli import verify_command
from witness.confirm import check_output_uniqueness, render_finding
from witness.contract_bind import check_contract_binding
from witness.critique import Finding
from witness.dafny_runner import run_dafny
from witness.draft import DraftSpec
from witness.lock import draft_spec_from_locked, load_locked_spec
from witness.manifest import discover_manifest, load_manifest
from witness.repo_verify import verify_repo
from witness.testgen import TestGenResult
from witness.ui import create_server

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestCodeReviewFixes(unittest.TestCase):
    def test_all_manifest_locked_specs_bind_cleanly(self):
        manifest = load_manifest(REPO_ROOT / "witness.toml")
        bound = 0
        for fn in manifest.functions:
            if fn.spec_path is not None:
                res = check_contract_binding(fn.impl_path.read_text(), load_locked_spec(fn.spec_path))
                self.assertTrue(res.matched, f"{fn.name}: {res.violations}")
                bound += 1
        self.assertGreaterEqual(bound, 6)

    def test_contract_binding_rejects_tampered_impl_across_all_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_dir = tmp_path / "src"
            specs_dir = tmp_path / "specs"
            src_dir.mkdir()
            specs_dir.mkdir()

            lock_src = REPO_ROOT / "specs" / "SplitPayment.locked.json"
            lock_dst = specs_dir / "SplitPayment.locked.json"
            impl_dst = src_dir / "split_payment.dfy"
            lock_dst.write_text(lock_src.read_text())

            tampered = """\
function SumSeq(s: seq<nat>): nat
{
  0
}

method SplitPayment(totalCents: nat, numRecipients: nat) returns (shares: seq<nat>)
  requires numRecipients > 0
  requires totalCents >= 0
  ensures |shares| == numRecipients
  ensures SumSeq(shares) == totalCents
{
  shares := seq(numRecipients, _ => 0);
}
"""
            impl_dst.write_text(tampered)

            entry, _ = get_or_verify(impl_dst, cache_dir=tmp_path / "cache", spec_path=lock_dst)
            self.assertEqual(entry.verdict, "SPEC_DRIFT")
            self.assertEqual(verify_command(impl_dst, spec_path=lock_dst), 4)

            rep = verify_repo(discover_manifest(tmp_path), cache_dir=tmp_path / "cache")
            self.assertEqual(rep.spec_drift_count, 1)
            self.assertEqual(rep.exit_code, 4)

            b_res = build_verified(impl_dst, target="py", out_dir=tmp_path / "dist")
            self.assertFalse(b_res.success)
            self.assertIn("SPEC_DRIFT", b_res.error or "")

            bun = build_jvm_bundle([impl_dst], out_dir=tmp_path / "bundle", allow_unsigned=True)
            self.assertFalse(bun.success)
            self.assertIn("SPEC_DRIFT", bun.error or "")

    def test_ui_owner_token_protects_api_endpoints(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            server, _state = create_server(tmp_path, host="127.0.0.1", port=0, owner_token="launch-secret-123")
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            base = f"http://127.0.0.1:{port}"
            try:
                req_unauth = urllib.request.Request(f"{base}/api/repo", method="GET")
                with self.assertRaises(urllib.error.HTTPError) as ctx:
                    urllib.request.urlopen(req_unauth, timeout=5)
                self.assertEqual(ctx.exception.code, 401)
                ctx.exception.close()

                req_hdr = urllib.request.Request(
                    f"{base}/api/repo",
                    method="GET",
                    headers={"X-Witness-Owner-Token": "launch-secret-123"},
                )
                with urllib.request.urlopen(req_hdr, timeout=5) as resp:
                    self.assertEqual(resp.status, 200)

                cj = CookieJar()
                opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
                with opener.open(f"{base}/?token=launch-secret-123", timeout=5) as r_idx:
                    self.assertEqual(r_idx.status, 200)
                with opener.open(f"{base}/api/sessions", timeout=5) as r_sess:
                    self.assertEqual(r_sess.status, 200)
            finally:
                server.shutdown()
                server.server_close()

    def test_buggy_post_ledger_refutes_cleanly_and_harness_error_exits_3(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_dir = tmp_path / "src"
            specs_dir = tmp_path / "specs"
            src_dir.mkdir()
            specs_dir.mkdir()

            lock_dst = specs_dir / "PostLedger.locked.json"
            lock_dst.write_text((REPO_ROOT / "specs" / "PostLedger.locked.json").read_text())

            buggy_pl = """\
datatype LedgerState = LedgerState(balanceCents: int, txCount: nat)

method InitLedger(openingCents: int) returns (state: LedgerState)
  requires openingCents >= 0
  ensures state == LedgerState(openingCents, 0)
{
  state := LedgerState(openingCents, 0);
}

method PostLedger(state: LedgerState, amountCents: int) returns (nextState: LedgerState, accepted: bool, balanceCents: int)
  requires amountCents != 0
  ensures amountCents > 0 ==> accepted && nextState == LedgerState(state.balanceCents + amountCents, state.txCount + 1) && balanceCents == state.balanceCents + amountCents
  ensures amountCents < 0 && state.balanceCents + amountCents < -1500 ==> !accepted && nextState == state && balanceCents == state.balanceCents
  ensures amountCents < 0 && state.balanceCents + amountCents >= -1500 && state.balanceCents + amountCents < -1000 ==> accepted && nextState == LedgerState(state.balanceCents + amountCents - 1000, state.txCount + 1) && balanceCents == state.balanceCents + amountCents - 1000
  ensures amountCents < 0 && state.balanceCents + amountCents >= -1000 ==> accepted && nextState == LedgerState(state.balanceCents + amountCents, state.txCount + 1) && balanceCents == state.balanceCents + amountCents
  ensures state.balanceCents >= -2500 ==> nextState.balanceCents >= -2500 && balanceCents >= -2500
{
  nextState := state;
  accepted := false;
  balanceCents := state.balanceCents;
}
"""
            pl_path = src_dir / "post_ledger.dfy"
            pl_path.write_text(buggy_pl)

            entry, _ = get_or_verify(pl_path, cache_dir=tmp_path / "cache", spec_path=lock_dst)
            self.assertEqual(entry.verdict, "REFUTED")
            self.assertIsNotNone(entry.witness_input)

            with patch("witness.cli.get_or_verify", side_effect=RuntimeError("boom")):
                self.assertEqual(verify_command(pl_path, spec_path=lock_dst), 3)

    def test_transitive_include_invalidates_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            h2 = tmp_path / "h2.dfy"
            h1 = tmp_path / "h1.dfy"
            main = tmp_path / "main.dfy"

            h2.write_text("function Double(x: int): int { x * 2 }\n")
            h1.write_text('include "h2.dfy"\nfunction Quad(x: int): int { Double(Double(x)) }\n')
            main.write_text(
                'include "h1.dfy"\nmethod FourX(x: int) returns (r: int)\n  ensures r == 4 * x\n{\n  r := Quad(x);\n}\n'
            )

            cache_dir = tmp_path / "cache"
            e1, hit1 = get_or_verify(main, cache_dir=cache_dir)
            self.assertFalse(hit1)
            self.assertEqual(e1.verdict, "VERIFIED")

            h2.write_text("function Double(x: int): int { x * 3 }\n")
            _, ih2, _ = compute_hashes(main)
            self.assertNotEqual(ih2, e1.impl_hash)

            e2, hit2 = get_or_verify(main, cache_dir=cache_dir)
            self.assertFalse(hit2)
            self.assertNotEqual(e2.verdict, "VERIFIED")

    def test_relational_uniqueness_detection_and_rendering(self):
        split_spec = DraftSpec(
            method_name="SplitPayment",
            parameters=[{"name": "totalCents", "type": "nat"}, {"name": "numRecipients", "type": "nat"}],
            return_name="shares",
            return_type="seq<nat>",
            requires=["numRecipients > 0"],
            ensures=[
                "|shares| == numRecipients",
                "SumSeq(shares) == totalCents",
                "forall i, j :: 0 <= i < numRecipients && 0 <= j < numRecipients ==> shares[i] <= shares[j] + 1",
            ],
            helper_functions=[
                {
                    "name": "SumSeq",
                    "dafny_code": "function SumSeq(s: seq<nat>): nat\n{\n  if |s| == 0 then 0 else s[0] + SumSeq(s[1..])\n}",
                }
            ],
        )
        f_rel = Finding(
            category="B",
            inputs={"totalCents": "10", "numRecipients": "3"},
            output="[3, 3, 4]",
            spec_justification="Remainder can land on any recipient.",
            human_concern="Last recipient gets the extra cent?",
        )
        self.assertIs(check_output_uniqueness(split_spec, f_rel), False)
        self.assertIn("may return [3, 3, 4]", render_finding(split_spec, f_rel, output_unique=False))

        cap_spec = DraftSpec(
            method_name="ApplyFeeCap",
            parameters=[{"name": "requestedFee", "type": "int"}, {"name": "cap", "type": "int"}],
            return_name="actualFee",
            return_type="int",
            requires=["requestedFee >= 0", "cap >= 0"],
            ensures=[
                "actualFee <= cap",
                "actualFee <= requestedFee",
                "requestedFee <= cap ==> actualFee == requestedFee",
                "requestedFee > cap ==> actualFee == cap",
            ],
        )
        f_det = Finding(
            category="B",
            inputs={"requestedFee": "100", "cap": "50"},
            output="50",
            spec_justification="Capped at 50.",
            human_concern="Confirm cap?",
        )
        self.assertIs(check_output_uniqueness(cap_spec, f_det), True)
        self.assertIn("returns 50.", render_finding(cap_spec, f_det, output_unique=True))

    def test_legacy_locks_migrated_and_cleanup_invariants(self):
        for name in ("ApplyFeeCap", "payWithdrawals", "SplitPayment"):
            locked = load_locked_spec(REPO_ROOT / "specs" / f"{name}.locked.json")
            self.assertIsNotNone(draft_spec_from_locked(locked))
            if name in ("ApplyFeeCap", "payWithdrawals"):
                self.assertGreater(len(locked.confirmations), 0)
        self.assertFalse((REPO_ROOT / "specs" / "payoutRequests.locked.json").exists())
        self.assertIs(getattr(TestGenResult, "__test__", True), False)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_file = tmp_path / "sub" / "foo.dfy"
            src_file.parent.mkdir()
            src_file.write_text("method Foo(x: int) returns (y: int) ensures y == x { y := x; }\n")

            prev_cwd = os.getcwd()
            os.chdir(tmp_path)
            try:
                res_build = build_verified(src_file, target="py", signing_key=tmp_path / "missing.pem")
                self.assertEqual(res_build.out_dir.resolve(), (tmp_path / "dist" / "verified").resolve())
            finally:
                os.chdir(prev_cwd)

            fake_dafny = tmp_path / "slow_dafny.sh"
            fake_dafny.write_text(f"#!/bin/sh\n{sys.executable} -c 'import time; time.sleep(2)'\n")
            fake_dafny.chmod(fake_dafny.stat().st_mode | stat.S_IRWXU)
            res_to = run_dafny("verify", [str(src_file)], dafny_bin=fake_dafny, timeout=0.2)
            self.assertTrue(res_to.timed_out)

            _, _, th1 = compute_hashes(src_file)
            other_dafny = tmp_path / "other_dafny.sh"
            other_dafny.write_text("#!/bin/sh\necho 4.99.0\n")
            other_dafny.chmod(other_dafny.stat().st_mode | stat.S_IRWXU)
            _, _, th2 = compute_hashes(src_file, dafny_bin=other_dafny)
            self.assertNotEqual(th1, th2)

        lock_data = tomllib.loads((REPO_ROOT / "witness-toolchain.lock").read_text())
        checksums = lock_data.get("checksums", {})
        self.assertIn("dafny-4.11.0-arm64-macos-13.zip", checksums)
        self.assertIn("dafny-4.11.0-x64-ubuntu-22.04.zip", checksums)
        install_sh = (REPO_ROOT / "scripts" / "install-toolchain.sh").read_text()
        self.assertIn("EXPECTED_SHA", install_sh)
        self.assertIn("SHA-256 mismatch", install_sh)


if __name__ == "__main__":
    unittest.main()
