"""Tests for W-2: Deterministic Spec-Strength & Testimony Mutation Analysis."""

import io
import json
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from tests.test_horizontal_build import _resolve_dafny, _resolve_java_tools
from witness.bundle import build_jvm_bundle, generate_signing_keypair, verify_bundle
from witness.cli import main as cli_main
from witness.mutate import run_mutation_analysis
from witness.statement import generate_statement

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SHIPPING_DFY = _REPO_ROOT / "src" / "compute_shipping_fee.dfy"
_POST_LEDGER_DFY = _REPO_ROOT / "src" / "post_ledger.dfy"
_POST_LEDGER_LOCKED = _REPO_ROOT / "specs" / "PostLedger.locked.json"


class TestMutationAnalysis(unittest.TestCase):
    def test_mode_a_tight_spec_kills_all_impl_mutants(self):
        if not _resolve_dafny():
            self.skipTest("Dafny toolchain not available")

        report = run_mutation_analysis(_SHIPPING_DFY, mode="impl", max_mutants=12)
        self.assertIsNotNone(report.impl_summary)
        assert report.impl_summary is not None
        self.assertEqual(report.method_name, "ComputeShippingFee")
        self.assertEqual(report.impl_summary.survived, 0)
        self.assertEqual(report.impl_summary.score, 1.0)
        self.assertGreater(report.impl_summary.killed, 0)

    def test_mode_a_loose_spec_catches_survivors_and_extracts_z3_witnesses(self):
        if not _resolve_dafny():
            self.skipTest("Dafny toolchain not available")

        with tempfile.TemporaryDirectory(prefix="witness_mut_loose_") as tmp:
            loose_dfy = Path(tmp) / "loose_clamp.dfy"
            loose_dfy.write_text(
                """\
method LooseClamp(x: int) returns (y: int)
  requires x >= 0
  ensures y >= 0
{
  if x > 0 {
    y := x;
  } else {
    y := 0;
  }
}
"""
            )
            report = run_mutation_analysis(loose_dfy, mode="impl", max_mutants=12)
            assert report.impl_summary is not None
            self.assertGreater(report.impl_summary.survived, 0)
            self.assertLess(report.impl_summary.score or 0.0, 1.0)

            survivors = [m for m in report.impl_summary.mutants if m.status == "SURVIVED"]
            self.assertTrue(any(m.distinguishing_inputs.get("x") is not None for m in survivors), survivors)

            findings = report.to_findings()
            self.assertTrue(findings)
            self.assertEqual(findings[0].category, "A")
            self.assertTrue(findings[0].gate_passed)

    def test_mode_a_eliminates_equivalent_mutants_via_z3(self):
        if not _resolve_dafny():
            self.skipTest("Dafny toolchain not available")

        with tempfile.TemporaryDirectory(prefix="witness_mut_eq_") as tmp:
            eq_dfy = Path(tmp) / "equiv_abs.dfy"
            eq_dfy.write_text(
                """\
method AbsVal(x: int) returns (y: int)
  ensures x >= 0 ==> y == x
  ensures x < 0 ==> y == -x
{
  var zeroOffset := x + 0;
  if zeroOffset >= 0 {
    y := zeroOffset;
  } else {
    y := -zeroOffset;
  }
}
"""
            )
            report = run_mutation_analysis(eq_dfy, mode="impl", max_mutants=24)
            assert report.impl_summary is not None
            # `x + 0` -> `x - 0` is mathematically identical and must be excluded as EQUIVALENT.
            equivs = [m for m in report.impl_summary.mutants if m.status == "EQUIVALENT"]
            self.assertGreaterEqual(len(equivs), 1, report.impl_summary.mutants)
            self.assertEqual(report.impl_summary.survived, 0)
            self.assertEqual(report.impl_summary.score, 1.0)

    def test_mode_b_post_ledger_surfaces_unconfirmed_boundaries_and_equivalent_corollary(self):
        if not _resolve_dafny():
            self.skipTest("Dafny toolchain not available")

        report = run_mutation_analysis(
            _POST_LEDGER_DFY,
            spec_path=_POST_LEDGER_LOCKED,
            mode="both",
            max_mutants=24,
        )
        assert report.impl_summary is not None
        assert report.spec_summary is not None
        self.assertEqual(report.impl_summary.survived, 0)
        self.assertEqual(report.impl_summary.score, 1.0)

        self.assertGreater(report.spec_summary.killed, 0)
        self.assertGreater(report.spec_summary.equivalent, 0)
        self.assertGreater(report.spec_summary.survived, 0)
        survivors = [m for m in report.spec_summary.mutants if m.status == "SURVIVED"]
        self.assertTrue(
            any(
                "state" in m.distinguishing_inputs and "amountCents" in m.distinguishing_inputs
                for m in survivors
            ),
            survivors,
        )
        # Confirmed boundaries include the unconfirmed -1500 / -1000 pre-fee edges.
        snippets = " ".join(m.mutated_snippet for m in survivors)
        self.assertTrue("-1500" in snippets or "-1000" in snippets, snippets)

    def test_bundle_mutation_check_embeds_signed_scores_in_manifest_and_statement(self):
        if not _resolve_dafny():
            self.skipTest("Dafny toolchain not available")
        javac_bin, _ = _resolve_java_tools()
        if not javac_bin:
            self.skipTest("JDK 17+ javac not available")

        with tempfile.TemporaryDirectory(prefix="witness_mut_bundle_") as tmp:
            root = Path(tmp)
            proj = root / "project"
            (proj / "src").mkdir(parents=True)
            (proj / "specs").mkdir(parents=True)
            dfy_copy = proj / "src" / "post_ledger.dfy"
            shutil.copy2(_POST_LEDGER_DFY, dfy_copy)
            shutil.copy2(_POST_LEDGER_LOCKED, proj / "specs" / "PostLedger.locked.json")

            priv_pem = root / "key.pem"
            pub_pem = root / "key.pub.pem"
            generate_signing_keypair(priv_pem, pub_pem, algorithm="ed25519")

            bundle_dir = root / "bundle"
            res = build_jvm_bundle(
                [dfy_copy],
                out_dir=bundle_dir,
                bundle_name="ledger-mut-check",
                signing_key=priv_pem,
                require_locked_specs=True,
                mutation_check=True,
            )
            self.assertTrue(res.success, res.error)

            ver = verify_bundle(bundle_dir, public_key=pub_pem)
            self.assertTrue(ver.valid, ver.errors)
            assert ver.manifest is not None
            pl_entry = ver.manifest["functions"][0]
            self.assertIn("spec_strength", pl_entry)
            self.assertEqual(pl_entry["spec_strength"]["spec_tightness"]["score"], 1.0)
            self.assertGreater(pl_entry["spec_strength"]["testimony_coverage"]["survived"], 0)

            st_html = generate_statement(bundle_dir, public_key=pub_pem, output_format="html")
            self.assertTrue(st_html.success, st_html.errors)
            self.assertIn("Spec Strength &amp; Testimony Coverage", st_html.content)
            self.assertIn("Spec Tightness (impl mutants): 100.0%", st_html.content)

            st_md = generate_statement(bundle_dir, public_key=pub_pem, output_format="md")
            self.assertTrue(st_md.success, st_md.errors)
            self.assertIn("**Spec Tightness (impl):** `100.0%`", st_md.content)

    def test_cli_mutate_json_output(self):
        if not _resolve_dafny():
            self.skipTest("Dafny toolchain not available")

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["mutate", str(_SHIPPING_DFY), "--mode", "impl", "--format", "json", "--max-mutants", "8"])
        self.assertEqual(rc, 0)
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["method_name"], "ComputeShippingFee")
        self.assertEqual(payload["spec_tightness"]["score"], 1.0)


if __name__ == "__main__":
    unittest.main()
