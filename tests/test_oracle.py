"""Stdlib unittest suite for Roadmap #3: Verified test-oracle generator."""

from __future__ import annotations

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from witness.oracle import generate_oracle_tests

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestOracle(unittest.TestCase):
    def test_python_oracle_exact_mode_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = REPO_ROOT / "src" / "split_payment.dfy"
            spec = REPO_ROOT / "specs" / "SplitPayment.locked.json"

            good_sut = tmp_path / "good_split.py"
            good_sut.write_text(
                "def split_payment(total_cents, num_recipients):\n"
                "    base, rem = divmod(total_cents, num_recipients)\n"
                "    return [base + (1 if i < rem else 0) for i in range(num_recipients)]\n"
            )
            ok_res = generate_oracle_tests(
                src,
                target="py",
                mode="exact",
                sut=f"{good_sut}:split_payment",
                spec_path=spec,
                out_dir=tmp_path / "out_ok",
                trials=25,
                seed=7,
                run=True,
            )
            self.assertTrue(ok_res.success, msg=ok_res.error)
            self.assertTrue(ok_res.run_passed, msg=ok_res.run_output)
            self.assertGreaterEqual(ok_res.cases_count, 25)

            bad_sut = tmp_path / "bad_split.py"
            bad_sut.write_text(
                "def split_payment(total_cents, num_recipients):\n"
                "    base = total_cents // num_recipients\n"
                "    return [base] * num_recipients\n"
            )
            bad_res = generate_oracle_tests(
                src,
                target="py",
                mode="exact",
                sut=f"{bad_sut}:split_payment",
                spec_path=spec,
                out_dir=tmp_path / "out_bad",
                trials=25,
                seed=7,
                run=True,
            )
            self.assertTrue(bad_res.success, msg=bad_res.error)
            self.assertFalse(bad_res.run_passed)
            self.assertIn("Oracle mismatch", bad_res.run_output)

    def test_python_oracle_contract_mode_allows_valid_alternate_order_and_catches_bug(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = REPO_ROOT / "src" / "split_payment.dfy"
            spec = REPO_ROOT / "specs" / "SplitPayment.locked.json"

            alt_sut = tmp_path / "alt_split.py"
            alt_sut.write_text(
                "def split_payment(total_cents, num_recipients):\n"
                "    base, rem = divmod(total_cents, num_recipients)\n"
                "    front = num_recipients - rem\n"
                "    return [base + (1 if i >= front else 0) for i in range(num_recipients)]\n"
            )
            alt_res = generate_oracle_tests(
                src,
                target="py",
                mode="contract",
                sut=f"{alt_sut}:split_payment",
                spec_path=spec,
                out_dir=tmp_path / "out_alt",
                trials=25,
                seed=11,
                run=True,
            )
            self.assertTrue(alt_res.success, msg=alt_res.error)
            self.assertIsNotNone(alt_res.checker_module_path)
            self.assertTrue(alt_res.run_passed, msg=alt_res.run_output)

            buggy_sut = tmp_path / "buggy_split.py"
            buggy_sut.write_text(
                "def split_payment(total_cents, num_recipients):\n"
                "    base = total_cents // num_recipients\n"
                "    return [base] * num_recipients\n"
            )
            bug_res = generate_oracle_tests(
                src,
                target="py",
                mode="contract",
                sut=f"{buggy_sut}:split_payment",
                spec_path=spec,
                out_dir=tmp_path / "out_bug",
                trials=25,
                seed=11,
                run=True,
            )
            self.assertTrue(bug_res.success, msg=bug_res.error)
            self.assertFalse(bug_res.run_passed)
            self.assertIn("Contract violation", bug_res.run_output)

    def test_python_oracle_cases_jsonl_catches_targeted_bug(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = REPO_ROOT / "src" / "apply_fee_cap.dfy"
            spec = REPO_ROOT / "specs" / "ApplyFeeCap.locked.json"
            sut = tmp_path / "fee_sut.py"
            sut.write_text(
                "def apply_fee_cap(fee, cap):\n"
                "    if fee == 777 and cap == 500:\n"
                "        return 999\n"
                "    return min(fee, cap)\n"
            )
            cases = tmp_path / "cases.jsonl"
            cases.write_text(json.dumps({"requestedFee": 777, "cap": 500}) + "\n")

            res = generate_oracle_tests(
                src,
                target="py",
                mode="exact",
                sut=f"{sut}:apply_fee_cap",
                spec_path=spec,
                out_dir=tmp_path / "out_jsonl",
                cases_jsonl=cases,
                trials=0,
                run=True,
            )
            self.assertTrue(res.success, msg=res.error)
            self.assertFalse(res.run_passed)
            self.assertIn("777", res.run_output)
            self.assertIn("999", res.run_output)

    @unittest.skipIf(shutil.which("node") is None, "node not installed")
    def test_ts_oracle_exact_mode_pass_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            src = REPO_ROOT / "src" / "apply_fee_cap.dfy"
            spec = REPO_ROOT / "specs" / "ApplyFeeCap.locked.json"

            good_js = tmp_path / "good_fee.mjs"
            good_js.write_text("export function applyFeeCap(fee, cap) { return fee <= cap ? fee : cap; }\n")
            ok_res = generate_oracle_tests(
                src,
                target="ts",
                mode="exact",
                sut=f"{good_js}#applyFeeCap",
                spec_path=spec,
                out_dir=tmp_path / "ts_ok",
                trials=20,
                seed=5,
                run=True,
            )
            self.assertTrue(ok_res.success, msg=ok_res.error)
            self.assertTrue(ok_res.run_passed, msg=ok_res.run_output)

            bad_js = tmp_path / "bad_fee.mjs"
            bad_js.write_text("export function applyFeeCap(fee, cap) { return fee; }\n")
            bad_res = generate_oracle_tests(
                src,
                target="ts",
                mode="exact",
                sut=f"{bad_js}#applyFeeCap",
                spec_path=spec,
                out_dir=tmp_path / "ts_bad",
                trials=20,
                seed=5,
                run=True,
            )
            self.assertTrue(bad_res.success, msg=bad_res.error)
            self.assertFalse(bad_res.run_passed)
            self.assertIn("Oracle mismatch", bad_res.run_output)


if __name__ == "__main__":
    unittest.main()
