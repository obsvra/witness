"""Unit and live-Dafny tests for v0.2 Developer-Friendly Harness."""

import importlib
import os
import sys
import tempfile
import tomllib
import unittest
from pathlib import Path

from witness.build import build_verified, parse_primary_signature
from witness.sanity_gate import DEFAULT_DAFNY_PATH

REPO_ROOT = Path(__file__).parent.parent


class TestHarnessPackagingAndSignature(unittest.TestCase):
    def test_pyproject_declares_witness_cli_entrypoint(self):
        data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text())
        self.assertEqual(data["project"]["scripts"]["witness"], "witness.cli:main")
        self.assertTrue((REPO_ROOT / "README.md").exists())
        self.assertTrue((REPO_ROOT / "scripts" / "install-toolchain.sh").exists())
        self.assertTrue((REPO_ROOT / ".github" / "workflows" / "witness-verify.yml").exists())

    def test_parse_primary_signature_extracts_method_params_and_return(self):
        src = (REPO_ROOT / "src" / "split_payment.dfy").read_text()
        sig = parse_primary_signature(src)
        self.assertEqual(sig.method_name, "SplitPayment")
        self.assertEqual(sig.python_name, "split_payment")
        self.assertEqual(sig.params, [("totalCents", "nat"), ("numRecipients", "nat")])
        self.assertEqual(sig.return_name, "shares")
        self.assertEqual(sig.return_type, "seq<nat>")

    def test_build_refuses_cheating_source_before_running_dafny(self):
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "cheater.dfy"
            bad.write_text(
                "method Cheat(x: nat) returns (y: nat)\n"
                "  ensures y > x\n"
                "{\n"
                "  assume false;\n"
                "  y := 0;\n"
                "}\n"
            )
            res = build_verified(bad, target="py", out_dir=Path(tmp) / "out", dafny_bin="/nonexistent/dafny")
            self.assertFalse(res.success)
            self.assertIn("Anti-cheat violation (assume)", res.error)


def _dafny_binary_available() -> bool:
    candidate = Path(os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)
    return candidate.exists()


@unittest.skipUnless(_dafny_binary_available(), "Dafny toolchain binary not available")
class TestVerifiedBuildLiveDafny(unittest.TestCase):
    """Empirical tests against the pinned Dafny 4.11.0 binary."""

    def test_exports_two_verified_python_modules_and_imports_both_without_collision(self):
        with tempfile.TemporaryDirectory(prefix="witness_v02_export_") as tmp:
            out_dir = Path(tmp) / "verified_pkg"

            res1 = build_verified(REPO_ROOT / "src" / "split_payment.dfy", target="py", out_dir=out_dir)
            self.assertTrue(res1.success, res1.error)
            self.assertIsNotNone(res1.wrapper_path)

            res2 = build_verified(REPO_ROOT / "src" / "apply_fee_cap.dfy", target="py", out_dir=out_dir)
            self.assertTrue(res2.success, res2.error)
            self.assertIsNotNone(res2.wrapper_path)

            # Import and call BOTH exported modules in the SAME Python process!
            sys.path.insert(0, str(tmp))
            try:
                importlib.invalidate_caches()
                split_mod = importlib.import_module("verified_pkg.split_payment")
                cap_mod = importlib.import_module("verified_pkg.apply_fee_cap")

                self.assertEqual(split_mod.split_payment(100, 3), [34, 33, 33])
                self.assertEqual(split_mod.split_payment(2, 5), [1, 1, 0, 0, 0])
                self.assertEqual(cap_mod.apply_fee_cap(150, 100), 100)
                self.assertEqual(cap_mod.apply_fee_cap(40, 100), 40)
                # Re-call split_payment after cap_mod to prove zero module_ clobbering!
                self.assertEqual(split_mod.split_payment(10, 4), [3, 3, 2, 2])
            finally:
                sys.path.remove(str(tmp))
                for mod_name in list(sys.modules):
                    if mod_name.startswith(("verified_pkg", "_witness_compiled_")):
                        del sys.modules[mod_name]

    def test_build_refuses_unverified_buggy_implementation(self):
        with tempfile.TemporaryDirectory() as tmp:
            res = build_verified(
                REPO_ROOT / "tests" / "fixtures" / "refuted_drops_remainder.dfy",
                target="py",
                out_dir=Path(tmp) / "out",
            )
            self.assertFalse(res.success)
            self.assertIn("verification/build failed", res.error)


if __name__ == "__main__":
    unittest.main()
