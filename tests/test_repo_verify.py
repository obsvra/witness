"""Unit and live-Dafny tests for Track 1: witness.toml manifest & incremental repo verification."""

import json
import os
import shutil
import tempfile
import unittest
from pathlib import Path

from witness.confirm import ConfirmationResult
from witness.draft import DraftSpec
from witness.lock import lock_spec, write_locked_spec
from witness.manifest import discover_manifest, load_manifest
from witness.repo_verify import (
    render_json_summary,
    render_markdown_summary,
    render_text_summary,
    topological_order,
    verify_repo,
)
from witness.sanity_gate import DEFAULT_DAFNY_PATH
from witness.verifier import VerifyResult

REPO_ROOT = Path(__file__).parent.parent
TOOLCHAIN_LOCK = REPO_ROOT / "witness-toolchain.lock"

BASE_FEE_DFY = """\
function ComputeBaseFee(amount: nat): nat
{
  amount / 10
}

method BaseFee(amount: nat) returns (fee: nat)
  ensures fee == ComputeBaseFee(amount)
{
  fee := amount / 10;
}
"""

BASE_FEE_V2_DFY = """\
function ComputeBaseFee(amount: nat): nat
{
  amount / 5
}

method BaseFee(amount: nat) returns (fee: nat)
  ensures fee == ComputeBaseFee(amount)
{
  fee := amount / 5;
}
"""

TOTAL_CHARGE_DFY = """\
include "base_fee.dfy"

method TotalCharge(amount: nat) returns (total: nat)
  ensures total == amount + ComputeBaseFee(amount)
{
  var f := BaseFee(amount);
  total := amount + f;
}
"""

INDEPENDENT_DFY = """\
method DoubleVal(x: nat) returns (y: nat)
  ensures y == 2 * x
{
  y := 2 * x;
}
"""

BUGGY_BASE_FEE_SPEC = DraftSpec(
    method_name="BaseFee",
    parameters=[{"name": "amount", "type": "nat"}],
    return_name="fee",
    return_type="nat",
    requires=[],
    ensures=["fee == amount / 10"],
)

BUGGY_BASE_FEE_DFY = """\
method BaseFee(amount: nat) returns (fee: nat)
  ensures fee == amount / 10
{
  fee := 0;
}
"""


class TestManifestAndIncrementalUnit(unittest.TestCase):
    def test_loads_repo_witness_toml_and_auto_discovers_includes(self):
        manifest = load_manifest(REPO_ROOT / "witness.toml")
        names = [fn.name for fn in manifest.functions]
        self.assertIn("SplitPayment", names)
        self.assertIn("ApplyFeeCap", names)

    def test_discover_manifest_detects_dafny_include_dependency_and_orders_topologically(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            src.mkdir()
            shutil.copy2(TOOLCHAIN_LOCK, root / "witness-toolchain.lock")
            (src / "base_fee.dfy").write_text(BASE_FEE_DFY)
            (src / "total_charge.dfy").write_text(TOTAL_CHARGE_DFY)
            (src / "double_val.dfy").write_text(INDEPENDENT_DFY)

            manifest = discover_manifest(root)
            by_name = {fn.name: fn for fn in manifest.functions}
            self.assertIn("BaseFee", by_name["TotalCharge"].depends_on)
            self.assertEqual(by_name["DoubleVal"].depends_on, [])

            ordered_names = [fn.name for fn in topological_order(manifest.functions)]
            self.assertLess(ordered_names.index("BaseFee"), ordered_names.index("TotalCharge"))

    def test_modular_spec_only_dependency_does_not_reverify_caller_on_impl_only_change(self):
        """When B has a separate locked spec and A declares depends_on=['B']
        without directly including B.dfy, refactoring B's implementation body
        re-verifies B while keeping A and C as instant cache hits."""
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            src = root / "src"
            specs = root / "specs"
            cache_dir = root / ".witness-cache"
            src.mkdir()
            specs.mkdir()
            shutil.copy2(TOOLCHAIN_LOCK, root / "witness-toolchain.lock")

            (src / "b.dfy").write_text("method B(x: nat) returns (y: nat) { y := x; }")
            (src / "a.dfy").write_text("method A(x: nat) returns (y: nat) { y := x; }")
            (src / "c.dfy").write_text("method C(x: nat) returns (y: nat) { y := x; }")
            (specs / "B.locked.json").write_text(json.dumps({
                "method_name": "B", "requirement": "id", "backend": "dafny",
                "spec_text": "method B(x: nat) returns (y: nat)", "content_hash": "h1", "confirmed_at": "now",
                "finding_count": 0, "depends_on": [],
            }))
            (root / "witness.toml").write_text(
                '[toolchain]\nlock = "witness-toolchain.lock"\n\n'
                '[[functions]]\nname = "B"\nimpl = "src/b.dfy"\nspec = "specs/B.locked.json"\n\n'
                '[[functions]]\nname = "A"\nimpl = "src/a.dfy"\ndepends_on = ["B"]\n\n'
                '[[functions]]\nname = "C"\nimpl = "src/c.dfy"\n'
            )

            called: list[str] = []

            def fake_verify(path: Path) -> VerifyResult:
                called.append(path.name)
                return VerifyResult(passed=True, exit_code=0, raw_output="ok")

            manifest = load_manifest(root / "witness.toml")
            r1 = verify_repo(manifest, cache_dir=cache_dir, verifier_fn=fake_verify)
            self.assertEqual(r1.exit_code, 0)
            self.assertEqual(r1.fresh_count, 3)
            self.assertEqual(r1.cached_count, 0)

            # Second run with zero changes -> 0 verifier calls!
            called.clear()
            r2 = verify_repo(manifest, cache_dir=cache_dir, verifier_fn=fake_verify)
            self.assertEqual(called, [])
            self.assertEqual(r2.cached_count, 3)

            # Impl-only edit to B (locked spec unchanged) -> ONLY B re-verifies!
            (src / "b.dfy").write_text("method B(x: nat) returns (y: nat) { var t := x; y := t; }")
            called.clear()
            r3 = verify_repo(manifest, cache_dir=cache_dir, verifier_fn=fake_verify)
            self.assertEqual(called, ["b.dfy"])
            self.assertEqual(r3.cached_count, 2)
            self.assertEqual(r3.fresh_count, 1)

            # Locked spec edit to B -> BOTH B and dependent A re-verify, C stays cached!
            (specs / "B.locked.json").write_text(json.dumps({
                "method_name": "B", "requirement": "id v2", "backend": "dafny",
                "spec_text": "method B(x: nat) returns (y: nat)\n// spec v2", "content_hash": "h2", "confirmed_at": "now",
                "finding_count": 0, "depends_on": [],
            }))
            called.clear()
            r4 = verify_repo(manifest, cache_dir=cache_dir, verifier_fn=fake_verify)
            self.assertEqual(called, ["b.dfy", "a.dfy"])
            by_name = {f.name: f for f in r4.functions}
            self.assertFalse(by_name["B"].from_cache)
            self.assertIn("spec", by_name["B"].change_reasons)
            self.assertFalse(by_name["A"].from_cache)
            self.assertIn("dep:B", by_name["A"].change_reasons)
            self.assertTrue(by_name["C"].from_cache)

            # Check renderers work cleanly.
            self.assertIn("PASS", render_markdown_summary(r4))
            self.assertIn("Summary:", render_text_summary(r4))
            self.assertEqual(json.loads(render_json_summary(r4))["exit_code"], 0)


def _dafny_binary_available() -> bool:
    candidate = Path(os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)
    return candidate.exists()


@unittest.skipUnless(_dafny_binary_available(), "Dafny toolchain binary not available")
class TestRepoVerifyLiveDafny(unittest.TestCase):
    """Empirical multi-function incremental verification against real Dafny 4.11.0."""

    def test_real_dafny_include_graph_caches_unchanged_and_invalidates_transitively(self):
        with tempfile.TemporaryDirectory(prefix="witness_repo_live_") as tmp:
            root = Path(tmp)
            src = root / "src"
            cache_dir = root / ".witness-cache"
            src.mkdir()
            shutil.copy2(TOOLCHAIN_LOCK, root / "witness-toolchain.lock")

            (src / "base_fee.dfy").write_text(BASE_FEE_DFY)
            (src / "total_charge.dfy").write_text(TOTAL_CHARGE_DFY)
            (src / "double_val.dfy").write_text(INDEPENDENT_DFY)

            manifest = discover_manifest(root)

            # Run 1: all 3 verified fresh against real Dafny 4.11.0.
            r1 = verify_repo(manifest, cache_dir=cache_dir)
            self.assertEqual(r1.exit_code, 0)
            self.assertEqual(r1.verified_count, 3)
            self.assertEqual(r1.fresh_count, 3)

            # Run 2: nothing changed -> 3/3 instant cache hits!
            r2 = verify_repo(manifest, cache_dir=cache_dir)
            self.assertEqual(r2.exit_code, 0)
            self.assertEqual(r2.cached_count, 3)
            self.assertEqual(r2.fresh_count, 0)

            # Run 3: edit `base_fee.dfy` (included by `total_charge.dfy`) ->
            # BaseFee + TotalCharge re-verify, DoubleVal stays cached!
            (src / "base_fee.dfy").write_text(BASE_FEE_V2_DFY)
            r3 = verify_repo(manifest, cache_dir=cache_dir)
            self.assertEqual(r3.exit_code, 0)
            by_name = {f.name: f for f in r3.functions}
            self.assertFalse(by_name["BaseFee"].from_cache)
            self.assertFalse(by_name["TotalCharge"].from_cache)
            self.assertIn("dep:BaseFee", by_name["TotalCharge"].change_reasons)
            self.assertTrue(by_name["DoubleVal"].from_cache)

    def test_real_dafny_repo_verify_reports_refuted_counterexample_in_markdown(self):
        with tempfile.TemporaryDirectory(prefix="witness_repo_refute_") as tmp:
            root = Path(tmp)
            src = root / "src"
            specs = root / "specs"
            cache_dir = root / ".witness-cache"
            src.mkdir()
            specs.mkdir()
            shutil.copy2(TOOLCHAIN_LOCK, root / "witness-toolchain.lock")

            locked = lock_spec(BUGGY_BASE_FEE_SPEC, "base fee", ConfirmationResult(all_accepted=True))
            write_locked_spec(locked, specs_dir=specs)
            (src / "base_fee.dfy").write_text(BUGGY_BASE_FEE_DFY)
            (src / "double_val.dfy").write_text(INDEPENDENT_DFY)

            manifest = discover_manifest(root)
            report = verify_repo(manifest, cache_dir=cache_dir)
            self.assertEqual(report.exit_code, 1)
            self.assertEqual(report.refuted_count, 1)
            self.assertEqual(report.verified_count, 1)
            md = render_markdown_summary(report)
            self.assertIn("REFUTED", md)
            self.assertIn("fee == amount / 10", md)


if __name__ == "__main__":
    unittest.main()
