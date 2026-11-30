import tempfile
import unittest
from pathlib import Path

from witness.cache import UNKNOWN_RETRY_BUDGET, compute_key, get_or_verify, load, store, CacheEntry

FIXTURES = Path(__file__).parent / "fixtures"
REPO_ROOT = Path(__file__).parent.parent
TOOLCHAIN_LOCK = REPO_ROOT / "witness-toolchain.lock"


class TestCache(unittest.TestCase):
    def test_key_stable_for_same_content(self):
        a = compute_key(FIXTURES / "verified_split_payment.dfy", TOOLCHAIN_LOCK)
        b = compute_key(FIXTURES / "verified_split_payment.dfy", TOOLCHAIN_LOCK)
        self.assertEqual(a, b)

    def test_key_differs_for_different_content(self):
        a = compute_key(FIXTURES / "verified_split_payment.dfy", TOOLCHAIN_LOCK)
        b = compute_key(FIXTURES / "refuted_drops_remainder.dfy", TOOLCHAIN_LOCK)
        self.assertNotEqual(a, b)

    def test_store_and_load_roundtrip(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            entry = CacheEntry(verdict="REFUTED", witness_input=[1, 5], witness_output=[0, 0, 0, 0, 0], failed_check="x")
            store(cache_dir, "somekey", entry)
            loaded = load(cache_dir, "somekey")
            self.assertEqual(loaded, entry)

    def test_load_missing_key_returns_none(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertIsNone(load(Path(tmp), "nonexistent"))

    def test_verified_is_cache_hit_on_second_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            entry1, hit1 = get_or_verify(FIXTURES / "verified_split_payment.dfy", cache_dir)
            entry2, hit2 = get_or_verify(FIXTURES / "verified_split_payment.dfy", cache_dir)
            self.assertFalse(hit1)
            self.assertTrue(hit2)
            self.assertEqual(entry1.verdict, "VERIFIED")
            self.assertEqual(entry2.verdict, "VERIFIED")

    def test_refuted_is_cache_hit_with_same_witness_on_second_call(self):
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            entry1, hit1 = get_or_verify(FIXTURES / "refuted_drops_remainder.dfy", cache_dir)
            entry2, hit2 = get_or_verify(FIXTURES / "refuted_drops_remainder.dfy", cache_dir)
            self.assertFalse(hit1)
            self.assertTrue(hit2)
            self.assertEqual(entry1, entry2)

    def test_unknown_retries_up_to_budget_then_becomes_a_hit(self):
        """The core asymmetric-cacheability claim: unlike VERIFIED/REFUTED,
        UNKNOWN shouldn't be trusted forever on the first miss -- it should
        retry (real fuzzing attempts, not a cached stub) up to the budget,
        then settle into being a genuine cache hit."""
        with tempfile.TemporaryDirectory() as tmp:
            cache_dir = Path(tmp)
            results = []
            for _ in range(UNKNOWN_RETRY_BUDGET + 2):
                entry, hit = get_or_verify(FIXTURES / "unknown_naive.dfy", cache_dir)
                results.append((entry.verdict, hit, entry.retries_used))

            # First call: miss. Next UNKNOWN_RETRY_BUDGET calls: still
            # misses (retries), each incrementing retries_used. After the
            # budget is exhausted: real cache hits.
            misses = [r for r in results if not r[1]]
            hits = [r for r in results if r[1]]
            self.assertEqual(len(misses), UNKNOWN_RETRY_BUDGET + 1)
            self.assertEqual(len(hits), 1)
            self.assertTrue(all(v == "UNKNOWN" for v, _, _ in results))
            self.assertEqual(misses[-1][2], UNKNOWN_RETRY_BUDGET)


if __name__ == "__main__":
    unittest.main()
