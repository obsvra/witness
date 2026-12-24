"""Unit and live-Dafny tests for Unit 7: 3-part atomic cache, auto-fuzz checkers, and testgen."""

import json
import os
import tempfile
import unittest
from pathlib import Path

from witness.cache import CacheEntry, compute_hashes, compute_key, get_or_verify, load, store
from witness.confirm import ConfirmationResult
from witness.draft import DraftSpec
from witness.fuzz import fuzz_against_spec, generate_checker_dfy
from witness.lock import draft_spec_from_locked, load_locked_spec, lock_spec, write_locked_spec
from witness.sanity_gate import DEFAULT_DAFNY_PATH
from witness.testgen import (
    generate_boundary_tests,
    infer_primary_method_name,
    wrap_for_test_generation,
)

REPO_ROOT = Path(__file__).parent.parent
TOOLCHAIN_LOCK = REPO_ROOT / "witness-toolchain.lock"

SPLIT_PAYMENT_SPEC = DraftSpec(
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

BUGGY_SPLIT_DFY = """\
function SumSeq(s: seq<nat>): nat
{
  if |s| == 0 then 0 else s[0] + SumSeq(s[1..])
}

method SplitPayment(totalCents: nat, numRecipients: nat) returns (shares: seq<nat>)
  requires numRecipients > 0
  ensures |shares| == numRecipients
  ensures SumSeq(shares) == totalCents
  ensures forall i, j :: 0 <= i < numRecipients && 0 <= j < numRecipients ==> shares[i] <= shares[j] + 1
{
  var base := totalCents / numRecipients;
  shares := [];
  var i := 0;
  while i < numRecipients
    invariant 0 <= i <= numRecipients && |shares| == i
  {
    shares := shares + [base];
    i := i + 1;
  }
}
"""

UNDER_ANNOTATED_SPLIT_DFY = """\
function SumSeq(s: seq<nat>): nat
{
  if |s| == 0 then 0 else s[0] + SumSeq(s[1..])
}

method SplitPayment(totalCents: nat, numRecipients: nat) returns (shares: seq<nat>)
  requires numRecipients > 0
  ensures |shares| == numRecipients
  ensures SumSeq(shares) == totalCents
  ensures forall i, j :: 0 <= i < numRecipients && 0 <= j < numRecipients ==> shares[i] <= shares[j] + 1
{
  var base := totalCents / numRecipients;
  var remainder := totalCents % numRecipients;
  shares := [];
  var i := 0;
  while i < numRecipients
  {
    shares := shares + (if i < remainder then [base + 1] else [base]);
    i := i + 1;
  }
}
"""


class TestCache3PartAndLockRoundTrip(unittest.TestCase):
    def test_three_part_hashes_separate_spec_from_impl(self):
        with tempfile.TemporaryDirectory() as tmp:
            impl = Path(tmp) / "impl.dfy"
            spec1 = Path(tmp) / "spec1.locked.json"
            spec2 = Path(tmp) / "spec2.locked.json"
            impl.write_text("method M() {}")
            spec1.write_text('{"v": 1}')
            spec2.write_text('{"v": 2}')

            s1, i1, t1 = compute_hashes(impl, spec_path=spec1, lock_path=TOOLCHAIN_LOCK)
            s2, i2, t2 = compute_hashes(impl, spec_path=spec2, lock_path=TOOLCHAIN_LOCK)
            self.assertNotEqual(s1, s2)
            self.assertEqual(i1, i2)
            self.assertEqual(t1, t2)
            self.assertNotEqual(
                compute_key(impl, TOOLCHAIN_LOCK, spec_path=spec1),
                compute_key(impl, TOOLCHAIN_LOCK, spec_path=spec2),
            )

    def test_atomic_store_leaves_no_temp_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            entry = CacheEntry(verdict="VERIFIED", spec_hash="aaa", impl_hash="bbb", toolchain_hash="ccc")
            store(cache_dir, "k1", entry)
            self.assertEqual(load(cache_dir, "k1"), entry)
            self.assertEqual(list(cache_dir.glob("*.tmp")), [])

    def test_locked_spec_roundtrips_draft_spec_and_loads_legacy_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            legacy_path = Path(tmp) / "Legacy.locked.json"
            legacy_path.write_text(
                json.dumps(
                    {
                        "method_name": "SplitPayment",
                        "requirement": "split payment",
                        "backend": "dafny",
                        "spec_text": "method SplitPayment(N: int, k: int) returns (shares: seq<int>)",
                        "content_hash": "legacyhash",
                        "confirmed_at": "2026-08-24T17:58:39+00:00",
                        "finding_count": 5,
                    }
                )
            )
            legacy = load_locked_spec(legacy_path)
            self.assertEqual(legacy.method_name, "SplitPayment")
            self.assertIsNone(draft_spec_from_locked(legacy))

            locked = lock_spec(SPLIT_PAYMENT_SPEC, "split payment", ConfirmationResult(all_accepted=True))
            path = write_locked_spec(locked, specs_dir=Path(tmp))
            reloaded = load_locked_spec(path)
            recovered = draft_spec_from_locked(reloaded)
            self.assertEqual(recovered, SPLIT_PAYMENT_SPEC)


class TestCheckerAndTestGenUnit(unittest.TestCase):
    def test_generate_checker_dfy_guards_requires_and_checks_ensures(self):
        code = generate_checker_dfy(SPLIT_PAYMENT_SPEC)
        self.assertIn("method WitnessCheckSplitPayment(", code)
        self.assertIn("if !(numRecipients > 0)", code)
        self.assertIn("__WITNESS_SKIP__", code)
        self.assertIn("SumSeq(shares) == totalCents", code)

    def test_wrap_for_test_generation_adds_module_and_test_entry(self):
        src = (REPO_ROOT / "src" / "apply_fee_cap.dfy").read_text()
        self.assertEqual(infer_primary_method_name(src), "ApplyFeeCap")
        wrapped, mod = wrap_for_test_generation(src, "ApplyFeeCap")
        self.assertEqual(mod, "ApplyFeeCapModule")
        self.assertIn("module ApplyFeeCapModule {", wrapped)
        self.assertIn("method {:testEntry} ApplyFeeCap(", wrapped)


def _dafny_binary_available() -> bool:
    candidate = Path(os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)
    return candidate.exists()


@unittest.skipUnless(_dafny_binary_available(), "Dafny toolchain binary not available")
class TestUnit7LiveDafny(unittest.TestCase):
    """Empirical end-to-end tests against the pinned Dafny 4.11.0 binary."""

    def test_auto_generated_fuzz_checker_refutes_buggy_and_marks_correct_unknown_without_sidecar(self):
        with tempfile.TemporaryDirectory() as tmp:
            buggy = Path(tmp) / "buggy_split.dfy"
            buggy.write_text(BUGGY_SPLIT_DFY)
            refuted = fuzz_against_spec(buggy, SPLIT_PAYMENT_SPEC, trials=50, seed=7)
            self.assertEqual(refuted.verdict, "REFUTED")
            self.assertEqual(refuted.failed_check, "SumSeq(shares) == totalCents")

            under_annotated = Path(tmp) / "unknown_split.dfy"
            under_annotated.write_text(UNDER_ANNOTATED_SPLIT_DFY)
            unknown = fuzz_against_spec(under_annotated, SPLIT_PAYMENT_SPEC, trials=50, seed=7)
            self.assertEqual(unknown.verdict, "UNKNOWN")
            self.assertGreater(unknown.trials_run, 0)

    def test_get_or_verify_with_locked_spec_uses_3part_key_and_auto_checker(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            locked = lock_spec(SPLIT_PAYMENT_SPEC, "split payment", ConfirmationResult(all_accepted=True))
            spec_path = write_locked_spec(locked, specs_dir=tmp_path)
            buggy = tmp_path / "buggy.dfy"
            buggy.write_text(BUGGY_SPLIT_DFY)
            cache_dir = tmp_path / "cache"

            entry1, hit1 = get_or_verify(buggy, cache_dir=cache_dir, lock_path=TOOLCHAIN_LOCK, spec_path=spec_path)
            entry2, hit2 = get_or_verify(buggy, cache_dir=cache_dir, lock_path=TOOLCHAIN_LOCK, spec_path=spec_path)
            self.assertFalse(hit1)
            self.assertTrue(hit2)
            self.assertEqual(entry1.verdict, "REFUTED")
            self.assertEqual(entry1.failed_check, "SumSeq(shares) == totalCents")
            self.assertIsNotNone(entry1.spec_hash)
            self.assertNotEqual(entry1.spec_hash, entry1.impl_hash)
            self.assertEqual(entry1, entry2)

    def test_generate_boundary_tests_produces_valid_dafny_test_suite(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "apply_fee_cap_tests.dfy"
            res = generate_boundary_tests(REPO_ROOT / "src" / "apply_fee_cap.dfy", mode="Block", out_path=out)
            self.assertTrue(res.success, res.error)
            self.assertGreaterEqual(res.test_count, 2)
            self.assertTrue(out.exists())
            text = out.read_text()
            self.assertIn("module ApplyFeeCapModuleUnitTests {", text)
            self.assertIn("method {:test} Test0()", text)


if __name__ == "__main__":
    unittest.main()
