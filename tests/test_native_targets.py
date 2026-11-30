"""End-to-end tests for native compiled targets: C# (.NET), Rust (+ C-ABI), and Go.

Runs live against pinned Dafny 4.11.0 plus installed native toolchains:
  - C#: compiles and executes real .NET library + harness via `dotnet run`
  - Rust: compiles and executes real Cargo crate via `cargo test`, AND links
    the emitted `cdylib` + C-ABI `.h` header into a real C binary via `cc`
  - Go: verifies Dafny Go translation + self-contained module structure (and
    executes `go test` whenever a `go` binary is installed)
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.test_horizontal_build import (
    BUGGY_DFY,
    CHEATING_DFY,
    ENUM_DFY,
    RECORD_SEQ_DFY,
    SPLIT_PAYMENT_DFY,
    TAGGED_SUM_DFY,
    TUPLE_DFY,
)
from witness.build import build_verified
from witness.sanity_gate import DEFAULT_DAFNY_PATH


def _resolve_dafny() -> Path | None:
    cand = Path(os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)
    return cand if cand.exists() else None


def _resolve_bin(name: str, fallback: str | None = None) -> str | None:
    found = shutil.which(name)
    if found:
        return found
    if fallback and Path(fallback).exists():
        return fallback
    return None


@unittest.skipIf(
    _resolve_dafny() is None or _resolve_bin("dotnet", "/opt/homebrew/bin/dotnet") is None,
    "Pinned Dafny or dotnet SDK not available",
)
class TestCSharpNativeTargetLive(unittest.TestCase):
    def test_cs_compiles_and_executes_all_types_live_in_dotnet(self) -> None:
        dotnet = _resolve_bin("dotnet", "/opt/homebrew/bin/dotnet")
        assert dotnet is not None

        with tempfile.TemporaryDirectory(prefix="witness_cs_live_") as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "dist"

            post_dfy = tmp_path / "post_transaction.dfy"
            post_dfy.write_text(TUPLE_DFY)
            enum_dfy = tmp_path / "transition_order.dfy"
            enum_dfy.write_text(ENUM_DFY)
            rec_dfy = tmp_path / "swap_pair_seq.dfy"
            rec_dfy.write_text(RECORD_SEQ_DFY)
            sum_dfy = tmp_path / "safe_divide.dfy"
            sum_dfy.write_text(TAGGED_SUM_DFY)

            r_split = build_verified(SPLIT_PAYMENT_DFY, target="cs", out_dir=out_dir)
            r_post = build_verified(post_dfy, target="cs", out_dir=out_dir)
            r_enum = build_verified(enum_dfy, target="cs", out_dir=out_dir)
            r_rec = build_verified(rec_dfy, target="cs", out_dir=out_dir)
            r_sum = build_verified(sum_dfy, target="cs", out_dir=out_dir)

            for r in (r_split, r_post, r_enum, r_rec, r_sum):
                self.assertTrue(r.success, msg=r.error)
                assert r.wrapper_path and r.artifact_dir

            # Build and run a real .NET console driver referencing the exported libraries.
            # Each library gets its own compilation check via a tiny driver project.
            def run_cs_check(lib_dir: Path, csproj_name: str, main_body: str) -> str:
                app_dir = tmp_path / f"driver_{lib_dir.name}"
                app_dir.mkdir()
                tfm = "net10.0"
                csproj_txt = (lib_dir / csproj_name).read_text()
                for line in csproj_txt.splitlines():
                    if "<TargetFramework>" in line:
                        tfm = line.strip().replace("<TargetFramework>", "").replace("</TargetFramework>", "")
                (app_dir / "Driver.csproj").write_text(
                    f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>{tfm}</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="{lib_dir / csproj_name}" />
  </ItemGroup>
</Project>
"""
                )
                (app_dir / "Program.cs").write_text(
                    f"using System;\nusing Witness.Verified;\nclass Program {{\n  static void Main() {{\n{main_body}\n  }}\n}}\n"
                )
                proc = subprocess.run(
                    [dotnet, "run", "--project", str(app_dir / "Driver.csproj")],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    proc.returncode,
                    0,
                    msg=f"dotnet run failed for {lib_dir.name}:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
                )
                return proc.stdout.strip().splitlines()[-1]

            out_split = run_cs_check(
                r_split.artifact_dir,
                "SplitPayment.csproj",
                '    var r = SplitPaymentVerified.SplitPayment(100, 3);\n'
                '    Console.WriteLine(string.Join(",", r));',
            )
            self.assertEqual(out_split, "34,33,33")

            out_post = run_cs_check(
                r_post.artifact_dir,
                "PostTransaction.csproj",
                '    var a = PostTransactionVerified.PostTransaction(10, -35);\n'
                '    var b = PostTransactionVerified.PostTransaction(10, -20);\n'
                '    var c = PostTransactionVerified.PostTransaction(10, -50);\n'
                '    Console.WriteLine($"{a.Item1}:{a.Item2}|{b.Item1}:{b.Item2}|{c.Item1}:{c.Item2}");',
            )
            self.assertEqual(out_post, "True:-35|True:-10|False:10")

            out_enum = run_cs_check(
                r_enum.artifact_dir,
                "TransitionOrder.csproj",
                '    var a = TransitionOrderVerified.TransitionOrder(OrderState.Pending, 100, 100);\n'
                '    var b = TransitionOrderVerified.TransitionOrder(OrderState.Cancelled, 500, 100);\n'
                '    Console.WriteLine($"{a}|{b}");',
            )
            self.assertEqual(out_enum, "Paid|Cancelled")

            out_rec = run_cs_check(
                r_rec.artifact_dir,
                "SwapPairSeq.csproj",
                '    var r = SwapPairSeqVerified.SwapPairSeq(new[] { new Pair(1, "alpha"), new Pair(2, "beta") });\n'
                '    Console.WriteLine($"{r[0].Key}:{r[0].Name}|{r[1].Key}:{r[1].Name}");',
            )
            self.assertEqual(out_rec, "2:beta|1:alpha")

            out_sum = run_cs_check(
                r_sum.artifact_dir,
                "SafeDivide.csproj",
                '    var ok = (Outcome.Ok)SafeDivideVerified.SafeDivide(-7, 3);\n'
                '    var err = (Outcome.Err)SafeDivideVerified.SafeDivide(10, 0);\n'
                '    Console.WriteLine($"{ok.Value}|{err.Code}:{err.Message}");',
            )
            self.assertEqual(out_sum, "-3|1:division by zero")

    def test_cs_refuses_cheating_and_buggy_sources(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_cs_sec_") as tmp:
            tmp_path = Path(tmp)
            cheat = tmp_path / "cheat.dfy"
            cheat.write_text(CHEATING_DFY)
            self.assertFalse(build_verified(cheat, target="cs", out_dir=tmp_path / "out").success)

            buggy = tmp_path / "buggy.dfy"
            buggy.write_text(BUGGY_DFY)
            self.assertFalse(build_verified(buggy, target="cs", out_dir=tmp_path / "out").success)


@unittest.skipIf(
    _resolve_dafny() is None or _resolve_bin("cargo", "/opt/homebrew/opt/rustup/bin/cargo") is None,
    "Pinned Dafny or Rust cargo toolchain not available",
)
class TestRustNativeTargetAndCABIFfiLive(unittest.TestCase):
    def test_rs_compiles_runs_cargo_test_and_links_c_abi_header(self) -> None:
        cargo = _resolve_bin("cargo", "/opt/homebrew/opt/rustup/bin/cargo")
        cc = _resolve_bin("cc", "/usr/bin/cc")
        assert cargo is not None

        with tempfile.TemporaryDirectory(prefix="witness_rs_live_") as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "dist"

            post_dfy = tmp_path / "post_transaction.dfy"
            post_dfy.write_text(TUPLE_DFY)
            sum_dfy = tmp_path / "safe_divide.dfy"
            sum_dfy.write_text(TAGGED_SUM_DFY)
            rec_dfy = tmp_path / "swap_pair_seq.dfy"
            rec_dfy.write_text(RECORD_SEQ_DFY)

            r_split = build_verified(SPLIT_PAYMENT_DFY, target="rs", out_dir=out_dir)
            r_post = build_verified(post_dfy, target="rs", out_dir=out_dir)
            r_sum = build_verified(sum_dfy, target="rs", out_dir=out_dir)
            r_rec = build_verified(rec_dfy, target="rs", out_dir=out_dir)

            for r in (r_split, r_post, r_sum, r_rec):
                self.assertTrue(r.success, msg=r.error)
                assert r.wrapper_path and r.artifact_dir

            # 1. Verify C-ABI header was emitted for scalar-tuple PostTransaction
            assert r_post.types_path is not None and r_post.types_path.suffix == ".h"
            self.assertIn("witness_post_transaction", r_post.types_path.read_text())

            # 2. Build a single Cargo workspace crate that tests all 4 exported crates at once
            # (reusing Cargo's single dependency resolution & build!).
            harness_dir = tmp_path / "rs_harness"
            (harness_dir / "src").mkdir(parents=True)
            (harness_dir / "Cargo.toml").write_text(
                f"""[package]
name = "witness_rs_harness"
version = "0.1.0"
edition = "2021"

[dependencies]
witness_split_payment = {{ path = "{r_split.artifact_dir}" }}
witness_post_transaction = {{ path = "{r_post.artifact_dir}" }}
witness_safe_divide = {{ path = "{r_sum.artifact_dir}" }}
witness_swap_pair_seq = {{ path = "{r_rec.artifact_dir}" }}
"""
            )
            (harness_dir / "src" / "lib.rs").write_text(
                """
#[cfg(test)]
mod tests {
    use witness_post_transaction::{post_transaction, witness_post_transaction};
    use witness_safe_divide::{safe_divide, Outcome};
    use witness_split_payment::split_payment;
    use witness_swap_pair_seq::{swap_pair_seq, Pair};

    #[test]
    fn verifies_all_exported_rust_crates() {
        assert_eq!(split_payment(100, 3), vec![34, 33, 33]);
        assert_eq!(split_payment(2, 5), vec![1, 1, 0, 0, 0]);

        assert_eq!(post_transaction(10, -35), (true, -35));
        assert_eq!(post_transaction(10, -20), (true, -10));
        assert_eq!(post_transaction(10, -50), (false, 10));

        let c_res = witness_post_transaction(10, -35);
        assert!(c_res.item_0 && c_res.item_1 == -35);

        assert_eq!(safe_divide(-7, 3), Outcome::Ok { value: -3 });
        assert_eq!(
            safe_divide(10, 0),
            Outcome::Err { code: 1, message: "division by zero".to_string() }
        );

        let swapped = swap_pair_seq(&[
            Pair { key: 1, name: "alpha".to_string() },
            Pair { key: 2, name: "beta".to_string() },
        ]);
        assert_eq!(
            swapped,
            vec![
                Pair { key: 2, name: "beta".to_string() },
                Pair { key: 1, name: "alpha".to_string() },
            ]
        );
    }
}
"""
            )
            proc = subprocess.run([cargo, "test"], cwd=harness_dir, capture_output=True, text=True)
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"cargo test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}",
            )

            # 3. Also build the cdylib and link it into a REAL C binary via cc!
            if cc is not None:
                build_cdylib = subprocess.run(
                    [cargo, "build", "--release"],
                    cwd=r_post.artifact_dir,
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(
                    build_cdylib.returncode,
                    0,
                    msg=f"cargo build --release failed:\n{build_cdylib.stdout}\n{build_cdylib.stderr}",
                )
                lib_dir = r_post.artifact_dir / "target" / "release"
                c_main = tmp_path / "main.c"
                c_main.write_text(
                    '#include <stdio.h>\n'
                    '#include "post_transaction.h"\n'
                    'int main(void) {\n'
                    '  PostTransactionResult a = witness_post_transaction(10, -35);\n'
                    '  PostTransactionResult b = witness_post_transaction(10, -50);\n'
                    '  printf("%d:%lld|%d:%lld\\n", a.item_0 ? 1 : 0, (long long)a.item_1, b.item_0 ? 1 : 0, (long long)b.item_1);\n'
                    '  return 0;\n'
                    '}\n'
                )
                c_bin = tmp_path / "c_caller"
                link = subprocess.run(
                    [
                        cc,
                        str(c_main),
                        f"-I{r_post.artifact_dir}",
                        f"-L{lib_dir}",
                        "-lwitness_post_transaction",
                        f"-Wl,-rpath,{lib_dir}",
                        "-o",
                        str(c_bin),
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(link.returncode, 0, msg=f"C link failed:\n{link.stderr}")
                run_c = subprocess.run([str(c_bin)], capture_output=True, text=True)
                self.assertEqual(run_c.returncode, 0, msg=run_c.stderr)
                self.assertEqual(run_c.stdout.strip(), "1:-35|0:10")


@unittest.skipIf(_resolve_dafny() is None, "Pinned Dafny binary not available")
class TestGoNativeTargetLive(unittest.TestCase):
    def test_go_verified_module_generation_and_structure(self) -> None:
        with tempfile.TemporaryDirectory(prefix="witness_go_live_") as tmp:
            tmp_path = Path(tmp)
            out_dir = tmp_path / "dist"

            post_dfy = tmp_path / "post_transaction.dfy"
            post_dfy.write_text(TUPLE_DFY)
            enum_dfy = tmp_path / "transition_order.dfy"
            enum_dfy.write_text(ENUM_DFY)
            sum_dfy = tmp_path / "safe_divide.dfy"
            sum_dfy.write_text(TAGGED_SUM_DFY)

            r_split = build_verified(SPLIT_PAYMENT_DFY, target="go", out_dir=out_dir)
            r_post = build_verified(post_dfy, target="go", out_dir=out_dir)
            r_enum = build_verified(enum_dfy, target="go", out_dir=out_dir)
            r_sum = build_verified(sum_dfy, target="go", out_dir=out_dir)

            for r in (r_split, r_post, r_enum, r_sum):
                self.assertTrue(r.success, msg=r.error)
                assert r.wrapper_path and r.artifact_dir
                self.assertTrue((r.artifact_dir / "go.mod").exists())
                self.assertTrue((r.artifact_dir / "internal" / "dafny" / "dafny.go").exists())
                self.assertTrue((r.artifact_dir / "internal" / "compiled" / "compiled.go").exists())

            post_go = r_post.wrapper_path.read_text()
            self.assertIn("func PostTransaction(balance int64, amount int64) (bool, int64)", post_go)
            self.assertIn('witness/verified/post_transaction/internal/compiled', post_go)

            enum_go = r_enum.wrapper_path.read_text()
            self.assertIn('OrderStatePaid OrderState = "Paid"', enum_go)

            sum_go = r_sum.wrapper_path.read_text()
            self.assertIn("type Outcome interface", sum_go)
            self.assertIn("type OutcomeErr struct", sum_go)

            # Anti-cheat refusal on Go target too
            cheat = tmp_path / "cheat.dfy"
            cheat.write_text(CHEATING_DFY)
            self.assertFalse(build_verified(cheat, target="go", out_dir=out_dir).success)

            # If `go` toolchain is installed, compile & execute a real `go test` too!
            go_bin = _resolve_bin("go", "/usr/local/go/bin/go")
            if go_bin:
                (r_post.artifact_dir / "post_transaction_test.go").write_text(
                    """package posttransaction

import "testing"

func TestPostTransaction(t *testing.T) {
\tok, bal := PostTransaction(10, -35)
\tif !ok || bal != -35 {
\t\tt.Fatalf("got (%v, %d), want (true, -35)", ok, bal)
\t}
}
"""
                )
                proc = subprocess.run([go_bin, "test", "./..."], cwd=r_post.artifact_dir, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)


if __name__ == "__main__":
    unittest.main()
