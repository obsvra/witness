import json
import shutil
import tempfile
import unittest
from pathlib import Path

from witness.cache_whyml import UNKNOWN_RETRY_BUDGET, CacheEntry, compute_hashes, get_or_verify

_HAS_WHY3 = shutil.which("why3") is not None

FIXTURES = Path(__file__).parent / "fixtures"
REPO_ROOT = Path(__file__).parent.parent
TOOLCHAIN_LOCK = REPO_ROOT / "why3-toolchain.lock"


def _write(path: Path, content: str) -> Path:
    path.write_text(content)
    return path


class TestComputeHashes(unittest.TestCase):
    def test_stable_for_same_content(self):
        with tempfile.TemporaryDirectory() as tmp:
            spec = _write(Path(tmp) / "spec.txt", "spec v1")
            impl = FIXTURES / "verified_fee_cap.mlw"
            a = compute_hashes(spec, impl, TOOLCHAIN_LOCK)
            b = compute_hashes(spec, impl, TOOLCHAIN_LOCK)
            self.assertEqual(a, b)

    def test_spec_hash_differs_independently_of_impl_hash(self):
        """The whole point of the real 3-part key: a spec-only change
        must not look identical to an impl-only change."""
        with tempfile.TemporaryDirectory() as tmp:
            spec_v1 = _write(Path(tmp) / "spec.txt", "spec v1")
            spec_v2 = _write(Path(tmp) / "spec2.txt", "spec v2")
            impl = FIXTURES / "verified_fee_cap.mlw"
            spec_hash_1, impl_hash_1, _ = compute_hashes(spec_v1, impl, TOOLCHAIN_LOCK)
            spec_hash_2, impl_hash_2, _ = compute_hashes(spec_v2, impl, TOOLCHAIN_LOCK)
            self.assertNotEqual(spec_hash_1, spec_hash_2)
            self.assertEqual(impl_hash_1, impl_hash_2)


@unittest.skipUnless(_HAS_WHY3, "Why3 toolchain not installed")
class TestGetOrVerify(unittest.TestCase):
    def test_verified_is_cache_hit_on_second_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            specs_dir = Path(tmp) / "specs"
            spec = _write(Path(tmp) / "spec.txt", "spec v1")
            fs = _fuzz_spec()
            entry1, hit1, attr1 = get_or_verify("fee_cap", spec, FIXTURES / "verified_fee_cap.mlw", fs, cache_dir, TOOLCHAIN_LOCK, specs_dir)
            entry2, hit2, attr2 = get_or_verify("fee_cap", spec, FIXTURES / "verified_fee_cap.mlw", fs, cache_dir, TOOLCHAIN_LOCK, specs_dir)
            self.assertFalse(hit1)
            self.assertTrue(hit2)
            self.assertEqual(entry1.verdict, "VERIFIED")
            self.assertEqual(entry2.verdict, "VERIFIED")
            self.assertIsNone(attr2)

    def test_refuted_is_cache_hit_with_same_witness_on_second_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            specs_dir = Path(tmp) / "specs"
            spec = _write(Path(tmp) / "spec.txt", "spec v1")
            fs = _fuzz_spec()
            entry1, hit1, _ = get_or_verify("fee_cap", spec, FIXTURES / "refuted_fee_uncapped.mlw", fs, cache_dir, TOOLCHAIN_LOCK, specs_dir)
            entry2, hit2, _ = get_or_verify("fee_cap", spec, FIXTURES / "refuted_fee_uncapped.mlw", fs, cache_dir, TOOLCHAIN_LOCK, specs_dir)
            self.assertFalse(hit1)
            self.assertTrue(hit2)
            self.assertEqual(entry1.verdict, "REFUTED")
            self.assertEqual(entry1, entry2)

    def test_unknown_retries_up_to_budget_then_becomes_a_hit(self):
        """A correct implementation, but `verify()` is forced to time out
        deterministically (a real, legitimate cause of Unknown -- not
        every Unknown is genuine undecidability) so fuzzing runs and
        correctly finds nothing, landing on UNKNOWN rather than a false
        REFUTED or a lucky VERIFIED."""
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            specs_dir = Path(tmp) / "specs"
            spec = _write(Path(tmp) / "spec.txt", "spec v1")
            fs = _fuzz_spec()
            results = []
            for _ in range(UNKNOWN_RETRY_BUDGET + 2):
                entry, hit, _ = get_or_verify(
                    "fee_cap", spec, FIXTURES / "verified_fee_cap.mlw", fs, cache_dir, TOOLCHAIN_LOCK, specs_dir,
                    verify_timelimit=0.0001, fuzz_trials=5,
                )
                results.append((entry.verdict, hit, entry.retries_used))
            misses = [r for r in results if not r[1]]
            hits = [r for r in results if r[1]]
            self.assertEqual(len(misses), UNKNOWN_RETRY_BUDGET + 1)
            self.assertEqual(len(hits), 1)

    def test_spec_only_change_is_attributed_correctly(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            specs_dir = Path(tmp) / "specs"
            spec_v1 = _write(Path(tmp) / "spec.txt", "spec v1")
            fs = _fuzz_spec()
            get_or_verify("fee_cap", spec_v1, FIXTURES / "verified_fee_cap.mlw", fs, cache_dir, TOOLCHAIN_LOCK, specs_dir)
            spec_v2 = _write(Path(tmp) / "spec.txt", "spec v2 -- different bytes")
            _, hit, attribution = get_or_verify("fee_cap", spec_v2, FIXTURES / "verified_fee_cap.mlw", fs, cache_dir, TOOLCHAIN_LOCK, specs_dir)
            self.assertFalse(hit)
            self.assertTrue(attribution.spec_changed)
            self.assertFalse(attribution.impl_changed)
            self.assertFalse(attribution.toolchain_changed)
            self.assertEqual(attribution.reasons(), ["spec"])

    def test_impl_only_change_is_attributed_correctly(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            specs_dir = Path(tmp) / "specs"
            spec = _write(Path(tmp) / "spec.txt", "spec v1")
            fs = _fuzz_spec()
            get_or_verify("fee_cap", spec, FIXTURES / "verified_fee_cap.mlw", fs, cache_dir, TOOLCHAIN_LOCK, specs_dir)
            _, hit, attribution = get_or_verify("fee_cap", spec, FIXTURES / "refuted_fee_uncapped.mlw", fs, cache_dir, TOOLCHAIN_LOCK, specs_dir)
            self.assertFalse(hit)
            self.assertFalse(attribution.spec_changed)
            self.assertTrue(attribution.impl_changed)
            self.assertEqual(attribution.reasons(), ["impl"])

    def test_dependency_propagation_invalidates_a_dependent(self):
        """B changes -> A (which declared depends_on: [B]) must be
        invalidated too, even though A's own hashes didn't change --
        the one thing a flat 2-function cache can't do at all."""
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp) / "cache"
            specs_dir = Path(tmp) / "specs"
            specs_dir.mkdir()
            (specs_dir / "A.locked.json").write_text(json.dumps({"method_name": "A", "depends_on": ["B"]}))
            (specs_dir / "B.locked.json").write_text(json.dumps({"method_name": "B", "depends_on": []}))

            spec_a = _write(Path(tmp) / "spec_a.txt", "spec a")
            spec_b_v1 = _write(Path(tmp) / "spec_b.txt", "spec b v1")
            fs = _fuzz_spec()

            get_or_verify("A", spec_a, FIXTURES / "verified_fee_cap.mlw", fs, cache_dir, TOOLCHAIN_LOCK, specs_dir, fuzz_trials=5)
            get_or_verify("B", spec_b_v1, FIXTURES / "verified_fee_cap.mlw", fs, cache_dir, TOOLCHAIN_LOCK, specs_dir, fuzz_trials=5)
            self.assertTrue((cache_dir / "A.json").exists())

            spec_b_v2 = _write(Path(tmp) / "spec_b.txt", "spec b v2 -- changed")
            get_or_verify("B", spec_b_v2, FIXTURES / "verified_fee_cap.mlw", fs, cache_dir, TOOLCHAIN_LOCK, specs_dir, fuzz_trials=5)

            self.assertFalse((cache_dir / "A.json").exists())  # invalidated by propagation, not by A's own hashes


def _fuzz_spec():
    from witness.fuzz import ArgDomain
    from witness.fuzz_whyml import WhyMLFuzzSpec

    return WhyMLFuzzSpec(
        target="fee_cap",
        return_name="result",
        args=[ArgDomain(name="requested", min=0, max=1000), ArgDomain(name="cap", min=0, max=1000)],
        boundary_cases=[(0, 0), (100, 0), (0, 100)],
    )


if __name__ == "__main__":
    unittest.main()
