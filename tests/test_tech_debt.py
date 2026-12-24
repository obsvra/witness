"""Stdlib unittest suite for Technical Debt #2 resolutions."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from witness.bundle import (
    BuildResult,
    _check_signing_key_hygiene,
    attest_build_result,
    build_dotnet_bundle,
    build_jvm_bundle,
)
from witness.cache import (
    CacheEntry,
    compute_hashes,
    find_near_hit,
    get_or_verify,
    load as load_cache,
    recheck_proof_artifact,
    store as store_cache,
)
from witness.critique import Finding, verify_finding
from witness.draft import DraftSpec
from witness.fuzz import fuzz_against_spec
from witness.manifest import FunctionEntry, RepoManifest
from witness.repo_verify import verify_repo
from witness.verifier import VerifyResult


def _spec_add_one() -> DraftSpec:
    return DraftSpec(
        method_name="AddOne",
        parameters=[{"name": "x", "type": "int"}],
        return_name="y",
        return_type="int",
        requires=["x >= 0"],
        ensures=["y >= x"],
    )


def _spec_double() -> DraftSpec:
    return DraftSpec(
        method_name="DoubleIt",
        parameters=[{"name": "x", "type": "int"}],
        return_name="y",
        return_type="int",
        requires=["x >= 1"],
        ensures=["y > x"],
    )


def _seed_old_toolchain_entry(cache_dir: Path, dfy_path: Path, old_tc: str = "old_tc_hash") -> tuple[str, str]:
    s_h, i_h, _cur_tc = compute_hashes(dfy_path)
    old_key = hashlib.sha256(f"{s_h}|{i_h}|{old_tc}".encode()).hexdigest()[:16]
    store_cache(
        cache_dir,
        old_key,
        CacheEntry(verdict="VERIFIED", spec_hash=s_h, impl_hash=i_h, toolchain_hash=old_tc),
    )
    return s_h, i_h


class TestTechDebt(unittest.TestCase):
    def test_verify_finding_concurrent_process_isolated(self) -> None:
        for mod_name in ("module_", "_dafny", "System_"):
            sys.modules.pop(mod_name, None)

        spec_a = _spec_add_one()
        spec_b = _spec_double()

        tasks = [
            (
                spec_a,
                Finding(
                    category="A",
                    inputs={"x": "5"},
                    output="5",
                    spec_justification="equal satisfies >= ",
                    human_concern="not strict increase",
                ),
                True,
            ),
            (
                spec_b,
                Finding(
                    category="A",
                    inputs={"x": "3"},
                    output="3",
                    spec_justification="false claim",
                    human_concern="bogus",
                ),
                False,
            ),
            (
                spec_b,
                Finding(
                    category="A",
                    inputs={"x": "3"},
                    output="4",
                    spec_justification="4 > 3",
                    human_concern="not actually doubled",
                ),
                True,
            ),
            (
                spec_a,
                Finding(
                    category="A",
                    inputs={"x": "5"},
                    output="5",
                    spec_justification="equal satisfies >= ",
                    human_concern="not strict increase",
                ),
                True,
            ),
        ]

        with ThreadPoolExecutor(max_workers=4) as pool:
            futures = [(pool.submit(verify_finding, spec, f), expected) for spec, f, expected in tasks]
            results = [(fut.result(), expected) for fut, expected in futures]

        for verified, expected in results:
            self.assertEqual(verified.gate_passed, expected, msg=verified.gate_detail)

        self.assertNotIn("module_", sys.modules)
        self.assertNotIn("_dafny", sys.modules)

    def test_fuzz_against_spec_concurrent_process_isolated(self) -> None:
        for mod_name in ("module_", "_dafny", "System_"):
            sys.modules.pop(mod_name, None)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            buggy_a = tmp_path / "BuggyAddOne.dfy"
            buggy_a.write_text(
                "method BuggyAddOne(x: int) returns (y: int)\n"
                "  requires x >= 0\n"
                "{\n"
                "  return x - 1;\n"
                "}\n"
            )
            spec_a = DraftSpec(
                method_name="BuggyAddOne",
                parameters=[{"name": "x", "type": "int"}],
                return_name="y",
                return_type="int",
                requires=["x >= 0"],
                ensures=["y >= x"],
            )
            buggy_b = tmp_path / "BuggyAbs.dfy"
            buggy_b.write_text(
                "method BuggyAbs(x: int) returns (y: int)\n"
                "{\n"
                "  return -5;\n"
                "}\n"
            )
            spec_b = DraftSpec(
                method_name="BuggyAbs",
                parameters=[{"name": "x", "type": "int"}],
                return_name="y",
                return_type="int",
                requires=[],
                ensures=["y >= 0"],
            )

            with ThreadPoolExecutor(max_workers=2) as pool:
                fa = pool.submit(fuzz_against_spec, buggy_a, spec_a, trials=20, seed=1)
                fb = pool.submit(fuzz_against_spec, buggy_b, spec_b, trials=20, seed=2)
                ra = fa.result()
                rb = fb.result()

            self.assertEqual(ra.verdict, "REFUTED")
            self.assertEqual(ra.failed_check, "y >= x")
            self.assertEqual(rb.verdict, "REFUTED")
            self.assertEqual(rb.failed_check, "y >= 0")
            self.assertNotIn("module_", sys.modules)
            self.assertNotIn("_dafny", sys.modules)

    def test_recheck_proof_artifact_pass_and_fail_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cache_dir = tmp_path / "cache"
            dfy_path = tmp_path / "Ok.dfy"
            dfy_path.write_text("method Ok(x: int) returns (y: int) ensures y == x { return x; }\n")

            s_h, i_h = _seed_old_toolchain_entry(cache_dir, dfy_path, old_tc="dafny_4_10")
            near = find_near_hit(cache_dir, s_h, i_h)
            self.assertIsNotNone(near)
            assert near is not None
            self.assertEqual(near.toolchain_hash, "dafny_4_10")

            res_ok = recheck_proof_artifact(
                dfy_path,
                cache_dir,
                verify_fn=lambda p: VerifyResult(passed=True, exit_code=0, raw_output="verified"),
            )
            self.assertIsNotNone(res_ok)
            assert res_ok is not None
            self.assertTrue(res_ok.passed)
            self.assertEqual(res_ok.previous_toolchain_hash, "dafny_4_10")
            self.assertEqual(res_ok.entry.rechecked_from_toolchain, "dafny_4_10")

            cache_dir_2 = tmp_path / "cache2"
            _seed_old_toolchain_entry(cache_dir_2, dfy_path, old_tc="dafny_4_9")
            _, _, cur_tc = compute_hashes(dfy_path)
            new_key = hashlib.sha256(f"{s_h}|{i_h}|{cur_tc}".encode()).hexdigest()[:16]
            res_fail = recheck_proof_artifact(
                dfy_path,
                cache_dir_2,
                verify_fn=lambda p: VerifyResult(passed=False, exit_code=1, raw_output="timeout"),
            )
            self.assertIsNotNone(res_fail)
            assert res_fail is not None
            self.assertFalse(res_fail.passed)
            self.assertEqual(res_fail.previous_toolchain_hash, "dafny_4_9")
            self.assertIsNone(load_cache(cache_dir_2, new_key))

    def test_get_or_verify_populates_rechecked_from_toolchain(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cache_dir = tmp_path / "cache"
            dfy_path = tmp_path / "Inc.dfy"
            dfy_path.write_text("method Inc(x: int) returns (y: int) ensures y == x + 1 { return x + 1; }\n")
            _seed_old_toolchain_entry(cache_dir, dfy_path, old_tc="prev_tc_hash")

            entry, from_cache = get_or_verify(dfy_path, cache_dir=cache_dir)
            self.assertFalse(from_cache)
            self.assertEqual(entry.verdict, "VERIFIED")
            self.assertEqual(entry.rechecked_from_toolchain, "prev_tc_hash")

    def test_verify_repo_records_tier1_recheck_on_toolchain_bump(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src_dir = tmp_path / "src"
            src_dir.mkdir()
            fn_path = src_dir / "Id.dfy"
            fn_path.write_text("method Id(x: int) returns (y: int) ensures y == x { return x; }\n")
            cache_dir = tmp_path / "cache"
            lock_file = tmp_path / "witness-toolchain.lock"
            lock_file.write_text('dafny_version = "4.10.0"\nz3_version = "4.12.1"\n')

            manifest = RepoManifest(
                root=tmp_path,
                toolchain_lock=lock_file,
                functions=[FunctionEntry(name="Id", impl_path=fn_path, spec_path=None, depends_on=[])],
            )
            fake_verify = lambda _p: VerifyResult(passed=True, exit_code=0, raw_output="1 verified")

            r1 = verify_repo(manifest, cache_dir=cache_dir, verifier_fn=fake_verify)
            self.assertEqual(r1.functions[0].verdict, "VERIFIED")
            self.assertFalse(r1.functions[0].tier1_rechecked)

            state = json.loads((cache_dir / "repo-state.json").read_text())
            old_tc = state["Id"]["toolchain_hash"]

            lock_file.write_text('dafny_version = "4.11.0"\nz3_version = "4.12.1"\n')

            r2 = verify_repo(manifest, cache_dir=cache_dir, verifier_fn=fake_verify)
            self.assertEqual(r2.functions[0].verdict, "VERIFIED")
            self.assertEqual(r2.functions[0].change_reasons, ["toolchain"])
            self.assertTrue(r2.functions[0].tier1_rechecked)
            self.assertEqual(r2.functions[0].rechecked_from_toolchain, old_tc)

    def test_signing_key_hygiene_refuses_inside_output_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bundle_dir = tmp_path / "bundle_out"
            bundle_dir.mkdir()
            key_inside = bundle_dir / "signing.key"
            key_inside.write_text("PRIVATE KEY PLACEHOLDER\n")
            dfy = tmp_path / "Fn.dfy"
            dfy.write_text("method Fn(x: int) returns (y: int) ensures y == x { return x; }\n")

            err, warns = _check_signing_key_hygiene(key_inside, bundle_dir)
            self.assertIsNotNone(err)
            assert err is not None
            self.assertIn("hygiene refused", err)
            self.assertEqual(warns, [])

            jvm_res = build_jvm_bundle([dfy], out_dir=bundle_dir, signing_key=key_inside)
            self.assertFalse(jvm_res.success)
            self.assertIn("hygiene refused", jvm_res.error or "")

            dotnet_res = build_dotnet_bundle([dfy], out_dir=bundle_dir, signing_key=key_inside)
            self.assertFalse(dotnet_res.success)
            self.assertIn("hygiene refused", dotnet_res.error or "")

            br = BuildResult(
                success=True,
                target="py",
                method_name="Fn",
                out_dir=bundle_dir,
                artifacts=[bundle_dir / "module_.py"],
            )
            with self.assertRaisesRegex(ValueError, "hygiene refused"):
                attest_build_result(br, dfy_path=dfy, signing_key=key_inside)

    def test_signing_key_hygiene_warns_dist_and_permissive_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bundle_dir = tmp_path / "release_bundle"
            bundle_dir.mkdir()
            dist_dir = tmp_path / "dist"
            dist_dir.mkdir()
            risky_key = dist_dir / "key.pem"
            risky_key.write_text("PRIVATE KEY PLACEHOLDER\n")
            os.chmod(risky_key, 0o644)

            err, warns = _check_signing_key_hygiene(risky_key, bundle_dir)
            self.assertIsNone(err)
            self.assertEqual(len(warns), 2)
            self.assertTrue(any("dist" in w for w in warns))
            self.assertTrue(any("0o644" in w or "chmod 600" in w for w in warns))

            safe_dir = tmp_path / "secrets"
            safe_dir.mkdir()
            clean_key = safe_dir / "key.pem"
            clean_key.write_text("PRIVATE KEY PLACEHOLDER\n")
            os.chmod(clean_key, 0o600)

            err2, warns2 = _check_signing_key_hygiene(clean_key, bundle_dir)
            self.assertIsNone(err2)
            self.assertEqual(warns2, [])


if __name__ == "__main__":
    unittest.main()
