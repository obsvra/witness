"""End-to-end tests for Track 2 horizontal language targets & algebraic datatypes.

Covers:
  - Dafny algebraic `datatype` parsing (enums, records, tagged sum types)
  - TypeScript `.d.ts` generation
  - Live Dafny 4.11.0 + Python execution for enums, records, `seq<Record>`,
    tagged sum types, and strings
  - Live Dafny 4.11.0 + Node.js execution (`--target ts` / `--target js`)
    using the zero-dependency `BigInt` Euclidean `bignumber_shim.cjs`
  - Refusal to export cheating (`assume false`) or failing proofs on `--target ts`
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from witness.build import (
    _render_ts_declarations,
    build_verified,
    parse_datatypes,
    parse_primary_signature,
)
from witness.sanity_gate import DEFAULT_DAFNY_PATH

REPO_ROOT = Path(__file__).resolve().parent.parent
SPLIT_PAYMENT_DFY = REPO_ROOT / "src" / "split_payment.dfy"


def _resolve_dafny() -> Path | None:
    cand = Path(os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)
    return cand if cand.exists() else None


def _resolve_node() -> str | None:
    return shutil.which("node") or (
        "/opt/homebrew/bin/node" if Path("/opt/homebrew/bin/node").exists() else None
    )


def _resolve_java_tools() -> tuple[str, str] | None:
    javac = shutil.which("javac") or (
        "/opt/homebrew/bin/javac" if Path("/opt/homebrew/bin/javac").exists() else None
    )
    java = shutil.which("java") or (
        "/opt/homebrew/bin/java" if Path("/opt/homebrew/bin/java").exists() else None
    )
    if javac and java:
        return javac, java
    return None


def _load_py_module(path: Path, mod_name: str):
    spec = importlib.util.spec_from_file_location(mod_name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


ENUM_DFY = """\
datatype OrderState = Pending | Paid | Cancelled

method TransitionOrder(state: OrderState, amountPaid: nat, orderTotal: nat) returns (next: OrderState)
  ensures state == Cancelled ==> next == Cancelled
  ensures state == Paid ==> next == Paid
  ensures state == Pending && amountPaid >= orderTotal ==> next == Paid
  ensures state == Pending && amountPaid < orderTotal ==> next == Pending
{
  match state {
    case Cancelled => return Cancelled;
    case Paid => return Paid;
    case Pending =>
      if amountPaid >= orderTotal {
        return Paid;
      } else {
        return Pending;
      }
  }
}
"""

RECORD_SEQ_DFY = """\
datatype Pair = Pair(key: int, name: string)

method SwapPairSeq(items: seq<Pair>) returns (result: seq<Pair>)
  ensures |result| == |items|
  ensures forall i :: 0 <= i < |items| ==> result[i] == items[|items| - 1 - i]
{
  result := [];
  var i := |items|;
  while i > 0
    invariant 0 <= i <= |items|
    invariant |result| == |items| - i
    invariant forall j :: 0 <= j < |result| ==> result[j] == items[|items| - 1 - j]
  {
    i := i - 1;
    result := result + [items[i]];
  }
}
"""

TAGGED_SUM_DFY = """\
datatype Outcome =
  | Ok(value: int)
  | Err(code: int, message: string)

method SafeDivide(a: int, b: int) returns (res: Outcome)
  ensures b == 0 ==> res == Err(1, "division by zero")
  ensures b != 0 ==> res == Ok(a / b)
{
  if b == 0 {
    return Err(1, "division by zero");
  }
  return Ok(a / b);
}
"""

TUPLE_DFY = """\
method PostTransaction(balance: int, amount: int) returns (result: (bool, int))
  requires balance > 0
  ensures balance + amount < -25 ==> result == (false, balance)
  ensures -25 <= balance + amount && balance + amount < -10 ==> result == (true, balance + amount - 10)
  ensures balance + amount >= -10 ==> result == (true, balance + amount)
{
  if balance + amount < -25 {
    return (false, balance);
  } else if balance + amount < -10 {
    return (true, balance + amount - 10);
  } else {
    return (true, balance + amount);
  }
}
"""

CHEATING_DFY = """\
method CheatJs(x: int) returns (y: int)
  ensures y > x
{
  assume false;
  y := x;
}
"""

BUGGY_DFY = """\
method BrokenJs(x: nat) returns (y: nat)
  ensures y == x + 1
{
  y := x;
}
"""


class TestDatatypeParsingAndDeclarations(unittest.TestCase):
    def test_parse_enum_record_and_tagged_sum(self) -> None:
        src = (
            "// leading comment\n"
            "datatype Color = Red | Green | Blue // inline\n"
            "datatype Pair = Pair(key: int, val: string)\n"
            "datatype Outcome =\n"
            "  | Ok(value: int) // success\n"
            "  | Err(code: int, reason: string)\n"
            "method DoWork(c: Color, xs: seq<Pair>) returns (o: Outcome)\n"
        )
        dts = parse_datatypes(src)
        self.assertEqual([d.name for d in dts], ["Color", "Pair", "Outcome"])
        self.assertTrue(dts[0].is_enum)
        self.assertEqual([v.name for v in dts[0].variants], ["Red", "Green", "Blue"])

        self.assertTrue(dts[1].is_single_record)
        self.assertEqual(dts[1].variants[0].fields, [("key", "int"), ("val", "string")])

        self.assertFalse(dts[2].is_enum)
        self.assertFalse(dts[2].is_single_record)
        self.assertEqual(dts[2].variants[0].name, "Ok")
        self.assertEqual(dts[2].variants[1].fields, [("code", "int"), ("reason", "string")])

        sig = parse_primary_signature(src)
        dts_text = _render_ts_declarations(
            sig, source_name="work.dfy", source_sha256="abcdef0123456789", toolchain="Dafny 4.11.0"
        )
        self.assertIn('export type Color = "Red" | "Green" | "Blue";', dts_text)
        self.assertIn("export interface Pair {", dts_text)
        self.assertIn("readonly key: number;", dts_text)
        self.assertIn("readonly val: string;", dts_text)
        self.assertIn('readonly tag: "Ok"; readonly value: number', dts_text)
        self.assertIn('readonly tag: "Err"; readonly code: number; readonly reason: string', dts_text)
        self.assertIn("export function doWork(c: Color, xs: Pair[]): Outcome;", dts_text)


@unittest.skipIf(_resolve_dafny() is None, "Pinned Dafny binary not available")
class TestPythonDatatypeExportLive(unittest.TestCase):
    def test_python_enum_record_and_tagged_sum_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_py_dt_") as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "dist"

            # 1. Enum state machine
            enum_dfy = tmp_path / "transition_order.dfy"
            enum_dfy.write_text(ENUM_DFY)
            res = build_verified(enum_dfy, target="py", out_dir=out_dir)
            self.assertTrue(res.success, msg=res.error)
            assert res.wrapper_path is not None
            mod = _load_py_module(res.wrapper_path, "witness_test_enum_mod")
            self.assertEqual(mod.transition_order(mod.OrderState.Pending, 100, 100), mod.OrderState.Paid)
            self.assertEqual(mod.transition_order("Pending", 50, 100), mod.OrderState.Pending)
            self.assertEqual(mod.transition_order(mod.OrderState.Cancelled, 500, 100), mod.OrderState.Cancelled)

            # 2. Record + seq<Record> + string field
            rec_dfy = tmp_path / "swap_pair_seq.dfy"
            rec_dfy.write_text(RECORD_SEQ_DFY)
            res2 = build_verified(rec_dfy, target="py", out_dir=out_dir)
            self.assertTrue(res2.success, msg=res2.error)
            assert res2.wrapper_path is not None
            mod2 = _load_py_module(res2.wrapper_path, "witness_test_rec_mod")
            items = [mod2.Pair(key=1, name="alpha"), mod2.Pair(key=2, name="beta")]
            self.assertEqual(
                mod2.swap_pair_seq(items),
                [mod2.Pair(key=2, name="beta"), mod2.Pair(key=1, name="alpha")],
            )
            self.assertEqual(mod2.swap_pair_seq([]), [])

            # 3. Tagged sum with string payload + negative Euclidean division
            sum_dfy = tmp_path / "safe_divide.dfy"
            sum_dfy.write_text(TAGGED_SUM_DFY)
            res3 = build_verified(sum_dfy, target="py", out_dir=out_dir)
            self.assertTrue(res3.success, msg=res3.error)
            assert res3.wrapper_path is not None
            mod3 = _load_py_module(res3.wrapper_path, "witness_test_sum_mod")
            self.assertEqual(mod3.safe_divide(10, 3), mod3.OutcomeOk(value=3))
            self.assertEqual(mod3.safe_divide(10, 0), mod3.OutcomeErr(code=1, message="division by zero"))

            # 4. Tuple return type `(bool, int)`
            tup_dfy = tmp_path / "post_transaction.dfy"
            tup_dfy.write_text(TUPLE_DFY)
            res4 = build_verified(tup_dfy, target="py", out_dir=out_dir)
            self.assertTrue(res4.success, msg=res4.error)
            assert res4.wrapper_path is not None
            mod4 = _load_py_module(res4.wrapper_path, "witness_test_tuple_mod")
            self.assertEqual(mod4.post_transaction(10, -35), (True, -35))
            self.assertEqual(mod4.post_transaction(10, -20), (True, -10))
            self.assertEqual(mod4.post_transaction(10, -50), (False, 10))


@unittest.skipIf(
    _resolve_dafny() is None or _resolve_node() is None,
    "Pinned Dafny binary or Node.js not available",
)
class TestTypeScriptExportLive(unittest.TestCase):
    def _run_node_esm(self, script: str) -> dict:
        node = _resolve_node()
        assert node is not None
        proc = subprocess.run(
            [node, "--input-type=module", "-e", script],
            capture_output=True,
            text=True,
        )
        self.assertEqual(
            proc.returncode,
            0,
            msg=f"Node execution failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
        )
        return json.loads(proc.stdout.strip())

    def test_split_payment_ts_export_and_node_execution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_ts_split_") as tmp:
            out_dir = Path(tmp) / "verified"
            res = build_verified(SPLIT_PAYMENT_DFY, target="ts", out_dir=out_dir)
            self.assertTrue(res.success, msg=res.error)
            assert res.wrapper_path is not None and res.types_path is not None
            self.assertTrue(res.wrapper_path.exists())
            self.assertTrue(res.types_path.exists())

            dts = res.types_path.read_text()
            self.assertIn(
                "export function splitPayment(totalCents: number, numRecipients: number): number[];",
                dts,
            )

            output = self._run_node_esm(
                f"""
                import {{ splitPayment }} from {json.dumps(res.wrapper_path.as_uri())};
                console.log(JSON.stringify({{
                  a: splitPayment(100, 3),
                  b: splitPayment(2, 5),
                  c: splitPayment(0, 4),
                }}));
                """
            )
            self.assertEqual(output["a"], [34, 33, 33])
            self.assertEqual(output["b"], [1, 1, 0, 0, 0])
            self.assertEqual(output["c"], [0, 0, 0, 0])

    def test_ts_enum_record_and_tagged_sum_node_execution(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_ts_dt_") as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "verified"

            enum_dfy = tmp_path / "transition_order.dfy"
            enum_dfy.write_text(ENUM_DFY)
            rec_dfy = tmp_path / "swap_pair_seq.dfy"
            rec_dfy.write_text(RECORD_SEQ_DFY)
            sum_dfy = tmp_path / "safe_divide.dfy"
            sum_dfy.write_text(TAGGED_SUM_DFY)

            r_enum = build_verified(enum_dfy, target="ts", out_dir=out_dir)
            r_rec = build_verified(rec_dfy, target="ts", out_dir=out_dir)
            r_sum = build_verified(sum_dfy, target="ts", out_dir=out_dir)
            self.assertTrue(r_enum.success, msg=r_enum.error)
            self.assertTrue(r_rec.success, msg=r_rec.error)
            self.assertTrue(r_sum.success, msg=r_sum.error)
            assert r_enum.wrapper_path and r_rec.wrapper_path and r_sum.wrapper_path
            assert r_enum.types_path and r_rec.types_path and r_sum.types_path

            self.assertIn('export type OrderState = "Pending" | "Paid" | "Cancelled";', r_enum.types_path.read_text())
            self.assertIn("export interface Pair {", r_rec.types_path.read_text())
            self.assertIn('readonly tag: "Err"; readonly code: number; readonly reason?: never' if False else 'readonly tag: "Err"; readonly code: number; readonly message: string', r_sum.types_path.read_text())

            output = self._run_node_esm(
                f"""
                import {{ transitionOrder }} from {json.dumps(r_enum.wrapper_path.as_uri())};
                import {{ swapPairSeq }} from {json.dumps(r_rec.wrapper_path.as_uri())};
                import {{ safeDivide }} from {json.dumps(r_sum.wrapper_path.as_uri())};

                console.log(JSON.stringify({{
                  paid: transitionOrder("Pending", 100, 100),
                  stillPending: transitionOrder("Pending", 50, 100),
                  cancelled: transitionOrder("Cancelled", 999, 100),
                  swapped: swapPairSeq([{{ key: 1, name: "alpha" }}, {{ key: 2, name: "beta" }}]),
                  ok: safeDivide(10, 3),
                  negOk: safeDivide(-7, 3),
                  err: safeDivide(10, 0),
                }}));
                """
            )
            self.assertEqual(output["paid"], "Paid")
            self.assertEqual(output["stillPending"], "Pending")
            self.assertEqual(output["cancelled"], "Cancelled")
            self.assertEqual(
                output["swapped"],
                [{"key": 2, "name": "beta"}, {"key": 1, "name": "alpha"}],
            )
            self.assertEqual(output["ok"], {"tag": "Ok", "value": 3})
            # Dafny uses Euclidean division: -7 / 3 == -3 (since -7 = 3*(-3) + 2, 0 <= 2 < 3)
            self.assertEqual(output["negOk"], {"tag": "Ok", "value": -3})
            self.assertEqual(output["err"], {"tag": "Err", "code": 1, "message": "division by zero"})

            # 4. Tuple return type `(bool, int)` in TypeScript / Node.js
            tup_dfy = tmp_path / "post_transaction.dfy"
            tup_dfy.write_text(TUPLE_DFY)
            r_tup = build_verified(tup_dfy, target="ts", out_dir=out_dir)
            self.assertTrue(r_tup.success, msg=r_tup.error)
            assert r_tup.wrapper_path and r_tup.types_path
            self.assertIn(
                "export function postTransaction(balance: number, amount: number): [boolean, number];",
                r_tup.types_path.read_text(),
            )
            tup_out = self._run_node_esm(
                f"""
                import {{ postTransaction }} from {json.dumps(r_tup.wrapper_path.as_uri())};
                console.log(JSON.stringify({{
                  pen: postTransaction(10, -35),
                  edge: postTransaction(10, -20),
                  rej: postTransaction(10, -50),
                }}));
                """
            )
            self.assertEqual(tup_out["pen"], [True, -35])
            self.assertEqual(tup_out["edge"], [True, -10])
            self.assertEqual(tup_out["rej"], [False, 10])

    def test_ts_refuses_cheating_and_unverified_proofs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_ts_sec_") as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "verified"

            cheat_dfy = tmp_path / "cheat.dfy"
            cheat_dfy.write_text(CHEATING_DFY)
            r_cheat = build_verified(cheat_dfy, target="ts", out_dir=out_dir)
            self.assertFalse(r_cheat.success)
            assert r_cheat.error is not None
            self.assertIn("cheating", r_cheat.error.lower())

            bug_dfy = tmp_path / "buggy.dfy"
            bug_dfy.write_text(BUGGY_DFY)
            r_bug = build_verified(bug_dfy, target="ts", out_dir=out_dir)
            self.assertFalse(r_bug.success)


@unittest.skipUnless(
    _resolve_dafny() is not None and _resolve_java_tools() is not None,
    "Requires Dafny toolchain and javac/java",
)
class TestLiveJavaBuildTarget(unittest.TestCase):
    def test_java_split_payment_adts_tuples_and_classpath_isolation(self) -> None:
        tools = _resolve_java_tools()
        assert tools is not None
        javac_bin, java_bin = tools

        with tempfile.TemporaryDirectory(prefix="witness_java_") as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "verified"

            enum_dfy = tmp_path / "transition_order.dfy"
            enum_dfy.write_text(ENUM_DFY)
            rec_dfy = tmp_path / "swap_pair_seq.dfy"
            rec_dfy.write_text(RECORD_SEQ_DFY)
            sum_dfy = tmp_path / "safe_divide.dfy"
            sum_dfy.write_text(TAGGED_SUM_DFY)
            tup_dfy = tmp_path / "post_transaction.dfy"
            tup_dfy.write_text(TUPLE_DFY)

            r_split = build_verified(SPLIT_PAYMENT_DFY, target="java", out_dir=out_dir)
            r_enum = build_verified(enum_dfy, target="java", out_dir=out_dir)
            r_rec = build_verified(rec_dfy, target="java", out_dir=out_dir)
            r_sum = build_verified(sum_dfy, target="java", out_dir=out_dir)
            r_tup = build_verified(tup_dfy, target="java", out_dir=out_dir)

            for r in (r_split, r_enum, r_rec, r_sum, r_tup):
                self.assertTrue(r.success, msg=r.error)
                assert r.wrapper_path is not None and r.types_path is not None and r.artifact_dir is not None
                self.assertTrue(r.wrapper_path.exists())
                self.assertTrue(r.types_path.exists())
                self.assertEqual(r.types_path.name, "pom.xml")
                src_root = r.artifact_dir / "src" / "main" / "java"
                # Ensure `_System` was cleanly relocated into an isolated internal package.
                self.assertFalse((src_root / "_System").exists())

            assert r_split.artifact_dir is not None and r_tup.wrapper_path is not None
            self.assertIn("public record PostTransactionResult(boolean item0, long item1)", r_tup.wrapper_path.read_text())

            # Compile ALL 5 libraries together in one javac `--release 17` unit to prove
            # both Java 17 compatibility and zero `_System.__default` classpath collision.
            classes_dir = tmp_path / "classes"
            classes_dir.mkdir()
            harness_src = tmp_path / "Main.java"
            harness_src.write_text(
                """\
import java.util.List;
import witness.verified.*;

public class Main {
  public static void main(String[] args) {
    assert SplitPayment.splitPayment(100, 3).equals(List.of(34L, 33L, 33L));
    assert SplitPayment.splitPayment(2, 5).equals(List.of(1L, 1L, 0L, 0L, 0L));
    assert SplitPayment.splitPayment(0, 4).equals(List.of(0L, 0L, 0L, 0L));

    assert TransitionOrder.transitionOrder(TransitionOrder.OrderState.Pending, 100, 100)
        == TransitionOrder.OrderState.Paid;
    assert TransitionOrder.transitionOrder(TransitionOrder.OrderState.Pending, 50, 100)
        == TransitionOrder.OrderState.Pending;
    assert TransitionOrder.transitionOrder(TransitionOrder.OrderState.Cancelled, 999, 100)
        == TransitionOrder.OrderState.Cancelled;

    var swapped = SwapPairSeq.swapPairSeq(List.of(
        new SwapPairSeq.Pair(1L, "alpha"),
        new SwapPairSeq.Pair(2L, "beta")
    ));
    assert swapped.equals(List.of(
        new SwapPairSeq.Pair(2L, "beta"),
        new SwapPairSeq.Pair(1L, "alpha")
    ));

    assert SafeDivide.safeDivide(10, 3).equals(new SafeDivide.Outcome.Ok(3L));
    assert SafeDivide.safeDivide(-7, 3).equals(new SafeDivide.Outcome.Ok(-3L));
    assert SafeDivide.safeDivide(10, 0).equals(new SafeDivide.Outcome.Err(1L, "division by zero"));

    assert PostTransaction.postTransaction(10, -35).equals(new PostTransaction.PostTransactionResult(true, -35L));
    assert PostTransaction.postTransaction(10, -20).equals(new PostTransaction.PostTransactionResult(true, -10L));
    assert PostTransaction.postTransaction(10, -50).equals(new PostTransaction.PostTransactionResult(false, 10L));

    System.out.println("JAVA_OK");
  }
}
"""
            )

            java_files: list[str] = [str(harness_src)]
            # Include bundled `dafny/*.java` once (all 5 Maven projects bundle it identically).
            dafny_rt = r_split.artifact_dir / "src" / "main" / "java" / "dafny"
            java_files.extend(str(p) for p in sorted(dafny_rt.glob("*.java")))
            for r in (r_split, r_enum, r_rec, r_sum, r_tup):
                assert r.artifact_dir is not None
                verified_pkg = r.artifact_dir / "src" / "main" / "java" / "witness" / "verified"
                java_files.extend(str(p) for p in sorted(verified_pkg.rglob("*.java")))

            comp = subprocess.run(
                [javac_bin, "--release", "17", "-d", str(classes_dir), *java_files],
                capture_output=True,
                text=True,
            )
            self.assertEqual(comp.returncode, 0, msg=f"javac failed:\n{comp.stdout}\n{comp.stderr}")

            run = subprocess.run(
                [java_bin, "-ea", "-cp", str(classes_dir), "Main"],
                capture_output=True,
                text=True,
            )
            self.assertEqual(run.returncode, 0, msg=f"java failed:\n{run.stdout}\n{run.stderr}")
            self.assertEqual(run.stdout.strip(), "JAVA_OK")

    def test_java_refuses_cheating_and_unverified_proofs(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_java_sec_") as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "verified"

            cheat_dfy = tmp_path / "cheat.dfy"
            cheat_dfy.write_text(CHEATING_DFY)
            r_cheat = build_verified(cheat_dfy, target="java", out_dir=out_dir)
            self.assertFalse(r_cheat.success)
            assert r_cheat.error is not None
            self.assertIn("cheating", r_cheat.error.lower())

            bug_dfy = tmp_path / "buggy.dfy"
            bug_dfy.write_text(BUGGY_DFY)
            r_bug = build_verified(bug_dfy, target="java", out_dir=out_dir)
            self.assertFalse(r_bug.success)


if __name__ == "__main__":
    unittest.main()
