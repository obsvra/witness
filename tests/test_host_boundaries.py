"""Live host-boundary safety, cross-target parity, and TCB metadata tests (§2.3).

Verifies:
  1. Fixed-width 64-bit native targets (`go`, `cs`, `rs` + C-ABI, `java`) fail
     loudly on out-of-range Dafny integer outputs (`2^80`) and negative `nat`
     inputs instead of silently wrapping/truncating.
  2. Arbitrary-precision Python computes exact `2^80`; JS/TS wraps `number`
     with fail-closed `RangeError` traps outside `[MIN_SAFE_INTEGER, MAX_SAFE_INTEGER]`
     and on negative `nat` inputs.
  3. Cross-target differential parity: Python verified output agrees 100% with
     `ts`, `go`, `cs`, `rs`, and `java` across boundary + seeded random inputs
     covering Euclidean division/modulo (negative dividends & divisors) and
     tuple/branching logic.
  4. `witness-manifest.json` (JVM & .NET), signed DSSE bundle predicates, and
     build provenance attestations (`attest_build_result`) embed valid
     `trusted_computing_base` metadata matching `schemas/*.v1.schema.json`.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import random
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests.test_bundle import (
    _BUILD_ATTESTATION_SCHEMA_PATH,
    _DOTNET_MANIFEST_SCHEMA_PATH,
    _MANIFEST_SCHEMA_PATH,
    _assert_valid_schema_doc,
)
from tests.test_horizontal_build import TUPLE_DFY
from witness.build import build_verified
from witness.bundle import (
    attest_build_result,
    build_dotnet_bundle,
    build_jvm_bundle,
    generate_signing_keypair,
    verify_build_attestation,
    verify_bundle,
)
from witness.dafny_runner import DEFAULT_DAFNY_PATH

MUL_INT_DFY = """\
method MulInt(a: int, b: int) returns (r: int)
  ensures r == a * b
{
  r := a * b;
}
"""

DOUBLE_NAT_DFY = """\
method DoubleNat(n: nat) returns (r: nat)
  ensures r == 2 * n
{
  r := 2 * n;
}
"""

EUC_DIV_MOD_DFY = """\
method EucDivMod(a: int, b: int) returns (q: int, rem: int)
  requires b != 0
  ensures a == q * b + rem
  ensures 0 <= rem < (if b > 0 then b else -b)
{
  q := a / b;
  rem := a % b;
}
"""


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


def _resolve_java_tools() -> tuple[str | None, str | None]:
    java = _resolve_bin("java", "/opt/homebrew/opt/openjdk@25/bin/java") or _resolve_bin(
        "java", "/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home/bin/java"
    )
    javac = _resolve_bin("javac", "/opt/homebrew/opt/openjdk@25/bin/javac") or _resolve_bin(
        "javac", "/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home/bin/javac"
    )
    return java, javac


def _build_vectors() -> list[tuple[int, int]]:
    rng = random.Random(20261224)
    vectors: list[tuple[int, int]] = [
        (0, 1),
        (0, -1),
        (7, 3),
        (-7, 3),
        (7, -3),
        (-7, -3),
        (1, 5),
        (-1, 5),
        (1, -5),
        (-1, -5),
        (100, 10),
        (-100, 10),
        (100, -10),
        (-100, -10),
        (2**31 - 1, 7),
        (-(2**31), 7),
        (2**31 - 1, -7),
        (-(2**31), -7),
    ]
    for _ in range(12):
        a = rng.randint(-100_000, 100_000)
        b = rng.choice([-1, 1]) * rng.randint(1, 997)
        vectors.append((a, b))
    return vectors


@unittest.skipIf(_resolve_dafny() is None, "Pinned Dafny binary not available")
class TestHostNarrowingBoundariesLive(unittest.TestCase):
    def test_arbitrary_precision_py_and_ts_handle_2_pow_80(self) -> None:
        node = _resolve_bin("node")
        expected = 1 << 80
        with tempfile.TemporaryDirectory(prefix="witness_arb_") as tmp:
            tmp_path = Path(tmp)
            mul_dfy = tmp_path / "mul_int.dfy"
            mul_dfy.write_text(MUL_INT_DFY)
            out_dir = tmp_path / "dist"

            r_py = build_verified(mul_dfy, target="py", out_dir=out_dir)
            self.assertTrue(r_py.success, msg=r_py.error)
            assert r_py.wrapper_path is not None
            spec = importlib.util.spec_from_file_location("mul_int_py", r_py.wrapper_path)
            assert spec and spec.loader
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            self.assertEqual(mod.mul_int(1 << 40, 1 << 40), expected)

            if node:
                nat_dfy = tmp_path / "double_nat.dfy"
                nat_dfy.write_text(DOUBLE_NAT_DFY)
                r_js = build_verified(mul_dfy, target="js", out_dir=out_dir)
                r_nat_js = build_verified(nat_dfy, target="js", out_dir=out_dir)
                self.assertTrue(r_js.success, msg=r_js.error)
                self.assertTrue(r_nat_js.success, msg=r_nat_js.error)
                assert r_js.wrapper_path is not None and r_nat_js.wrapper_path is not None
                proc = subprocess.run(
                    [
                        node,
                        "--input-type=module",
                        "-e",
                        f'import {{ mulInt }} from "{r_js.wrapper_path.as_uri()}"; '
                        f'import {{ doubleNat }} from "{r_nat_js.wrapper_path.as_uri()}"; '
                        'if (mulInt(6, 7) !== 42) throw new Error("bad mulInt"); '
                        'let out = []; '
                        'try { mulInt(1n << 40n, 1n << 40n); out.push("NO_OVERFLOW_TRAP"); } '
                        'catch (e) { out.push(e instanceof RangeError ? "OVERFLOW:" + e.message : "WRONG:" + e); } '
                        'try { doubleNat(-1); out.push("NO_NAT_TRAP"); } '
                        'catch (e) { out.push(e instanceof RangeError ? "NAT:" + e.message : "WRONG:" + e); } '
                        'console.log(JSON.stringify(out));',
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
                msgs = json.loads(proc.stdout.strip())
                self.assertIn("OVERFLOW:", msgs[0])
                self.assertIn("overflows JS safe integer boundary", msgs[0])
                self.assertIn("NAT:", msgs[1])
                self.assertIn("violates Dafny nat boundary", msgs[1])

    @unittest.skipIf(_resolve_bin("go", "/opt/homebrew/bin/go") is None, "Go toolchain not available")
    def test_go_traps_overflow_and_negative_nat(self) -> None:
        go_bin = _resolve_bin("go", "/opt/homebrew/bin/go")
        assert go_bin is not None
        with tempfile.TemporaryDirectory(prefix="witness_go_bound_") as tmp:
            tmp_path = Path(tmp)
            mul_dfy = tmp_path / "mul_int.dfy"
            mul_dfy.write_text(MUL_INT_DFY)
            nat_dfy = tmp_path / "double_nat.dfy"
            nat_dfy.write_text(DOUBLE_NAT_DFY)
            out_dir = tmp_path / "dist"

            r_mul = build_verified(mul_dfy, target="go", out_dir=out_dir)
            r_nat = build_verified(nat_dfy, target="go", out_dir=out_dir)
            self.assertTrue(r_mul.success, msg=r_mul.error)
            self.assertTrue(r_nat.success, msg=r_nat.error)
            assert r_mul.artifact_dir and r_nat.artifact_dir

            (r_mul.artifact_dir / "boundary_test.go").write_text(
                """package mulint

import (
	"strings"
	"testing"
)

func TestMulIntOverflowTraps(t *testing.T) {
	if got := MulInt(6, 7); got != 42 {
		t.Fatalf("got %d, want 42", got)
	}
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("expected panic on int64 overflow")
		}
		if !strings.Contains(r.(string), "overflows int64 boundary") {
			t.Fatalf("unexpected panic message: %v", r)
		}
	}()
	_ = MulInt(1<<40, 1<<40)
}
"""
            )
            p_mul = subprocess.run([go_bin, "test", "./..."], cwd=r_mul.artifact_dir, capture_output=True, text=True)
            self.assertEqual(p_mul.returncode, 0, msg=p_mul.stdout + p_mul.stderr)

            (r_nat.artifact_dir / "boundary_test.go").write_text(
                """package doublenat

import (
	"strings"
	"testing"
)

func TestDoubleNatNegativeTraps(t *testing.T) {
	if got := DoubleNat(21); got != 42 {
		t.Fatalf("got %d, want 42", got)
	}
	defer func() {
		r := recover()
		if r == nil {
			t.Fatal("expected panic on negative nat input")
		}
		if !strings.Contains(r.(string), "violates Dafny nat boundary") {
			t.Fatalf("unexpected panic message: %v", r)
		}
	}()
	_ = DoubleNat(-1)
}
"""
            )
            p_nat = subprocess.run([go_bin, "test", "./..."], cwd=r_nat.artifact_dir, capture_output=True, text=True)
            self.assertEqual(p_nat.returncode, 0, msg=p_nat.stdout + p_nat.stderr)

    @unittest.skipIf(_resolve_bin("cargo", str(Path.home() / ".cargo/bin/cargo")) is None, "Cargo not available")
    def test_rust_and_c_abi_trap_overflow_and_negative_nat(self) -> None:
        cargo = _resolve_bin("cargo", str(Path.home() / ".cargo/bin/cargo"))
        cc = _resolve_bin("cc", "/usr/bin/cc")
        assert cargo is not None

        with tempfile.TemporaryDirectory(prefix="witness_rs_bound_") as tmp:
            tmp_path = Path(tmp)
            mul_dfy = tmp_path / "mul_int.dfy"
            mul_dfy.write_text(MUL_INT_DFY)
            nat_dfy = tmp_path / "double_nat.dfy"
            nat_dfy.write_text(DOUBLE_NAT_DFY)
            out_dir = tmp_path / "dist"

            r_mul = build_verified(mul_dfy, target="rs", out_dir=out_dir)
            r_nat = build_verified(nat_dfy, target="rs", out_dir=out_dir)
            self.assertTrue(r_mul.success, msg=r_mul.error)
            self.assertTrue(r_nat.success, msg=r_nat.error)
            assert r_mul.artifact_dir and r_nat.artifact_dir and r_mul.types_path

            header_text = r_mul.types_path.read_text()
            self.assertIn("abort()", header_text)
            self.assertIn("Boundary safety:", header_text)

            harness = tmp_path / "harness"
            (harness / "src").mkdir(parents=True)
            (harness / "Cargo.toml").write_text(
                f"""[package]
name = "witness_boundary_harness"
version = "0.1.0"
edition = "2021"

[dependencies]
witness_mul_int = {{ path = "{r_mul.artifact_dir}" }}
witness_double_nat = {{ path = "{r_nat.artifact_dir}" }}
"""
            )
            (harness / "src" / "lib.rs").write_text(
                """#[cfg(test)]
mod tests {
    use witness_double_nat::double_nat;
    use witness_mul_int::mul_int;

    #[test]
    fn valid_calls() {
        assert_eq!(mul_int(6, 7), 42);
        assert_eq!(double_nat(21), 42);
    }

    #[test]
    #[should_panic(expected = "overflows i64 boundary")]
    fn mul_int_overflow_panics() {
        let _ = mul_int(1i64 << 40, 1i64 << 40);
    }

    #[test]
    #[should_panic(expected = "violates Dafny nat boundary")]
    fn double_nat_negative_panics() {
        let _ = double_nat(-1);
    }
}
"""
            )
            proc = subprocess.run([cargo, "test"], cwd=harness, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)

            if cc is not None:
                build_cdylib = subprocess.run([cargo, "build", "--release"], cwd=r_mul.artifact_dir, capture_output=True, text=True)
                self.assertEqual(build_cdylib.returncode, 0, msg=build_cdylib.stdout + build_cdylib.stderr)
                lib_dir = r_mul.artifact_dir / "target" / "release"
                c_src = tmp_path / "trap.c"
                c_src.write_text(
                    '#include <stdio.h>\n'
                    '#include "mul_int.h"\n'
                    'int main(void) {\n'
                    '  int64_t ok = witness_mul_int(6, 7);\n'
                    '  if (ok != 42) return 2;\n'
                    '  int64_t bad = witness_mul_int(1LL << 40, 1LL << 40);\n'
                    '  printf("UNEXPECTED:%lld\\n", (long long)bad);\n'
                    '  return 0;\n'
                    '}\n'
                )
                c_bin = tmp_path / "c_trap"
                link = subprocess.run(
                    [cc, str(c_src), f"-I{r_mul.artifact_dir}", f"-L{lib_dir}", "-lwitness_mul_int", f"-Wl,-rpath,{lib_dir}", "-o", str(c_bin)],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(link.returncode, 0, msg=link.stderr)
                run_c = subprocess.run([str(c_bin)], capture_output=True, text=True)
                self.assertNotEqual(run_c.returncode, 0, msg=f"C-ABI must abort on overflow, got stdout={run_c.stdout!r}")
                self.assertNotIn("UNEXPECTED:", run_c.stdout)

    @unittest.skipIf(_resolve_bin("dotnet", str(Path.home() / ".dotnet/dotnet")) is None, "dotnet SDK not available")
    def test_cs_traps_overflow_and_negative_nat(self) -> None:
        dotnet = _resolve_bin("dotnet", str(Path.home() / ".dotnet/dotnet"))
        assert dotnet is not None
        with tempfile.TemporaryDirectory(prefix="witness_cs_bound_") as tmp:
            tmp_path = Path(tmp)
            mul_dfy = tmp_path / "mul_int.dfy"
            mul_dfy.write_text(MUL_INT_DFY)
            nat_dfy = tmp_path / "double_nat.dfy"
            nat_dfy.write_text(DOUBLE_NAT_DFY)
            out_dir = tmp_path / "dist"

            r_mul = build_verified(mul_dfy, target="cs", out_dir=out_dir)
            r_nat = build_verified(nat_dfy, target="cs", out_dir=out_dir)
            self.assertTrue(r_mul.success, msg=r_mul.error)
            self.assertTrue(r_nat.success, msg=r_nat.error)
            assert r_mul.artifact_dir and r_nat.artifact_dir

            def _run_cs(lib_dir: Path, csproj: str, body: str) -> str:
                app = tmp_path / f"app_{lib_dir.name}"
                app.mkdir()
                tfm = "net10.0"
                for line in (lib_dir / csproj).read_text().splitlines():
                    if "<TargetFramework>" in line:
                        tfm = line.strip().replace("<TargetFramework>", "").replace("</TargetFramework>", "")
                (app / "App.csproj").write_text(
                    f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>{tfm}</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="{lib_dir / csproj}" />
  </ItemGroup>
</Project>
"""
                )
                (app / "Program.cs").write_text(f"using System;\nusing Witness.Verified;\nclass P {{ static void Main() {{\n{body}\n}} }}\n")
                proc = subprocess.run([dotnet, "run", "--project", str(app / "App.csproj")], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
                return proc.stdout.strip()

            mul_out = _run_cs(
                r_mul.artifact_dir,
                "MulInt.csproj",
                '  if (MulIntVerified.MulInt(6, 7) != 42) throw new Exception("bad");\n'
                '  try { MulIntVerified.MulInt(1L << 40, 1L << 40); Console.WriteLine("NO_TRAP"); }\n'
                '  catch (OverflowException e) { Console.WriteLine("OVERFLOW:" + e.Message); }',
            )
            self.assertIn("OVERFLOW:", mul_out)
            self.assertIn("overflows Int64 boundary", mul_out)

            nat_out = _run_cs(
                r_nat.artifact_dir,
                "DoubleNat.csproj",
                '  if (DoubleNatVerified.DoubleNat(21) != 42) throw new Exception("bad");\n'
                '  try { DoubleNatVerified.DoubleNat(-1); Console.WriteLine("NO_TRAP"); }\n'
                '  catch (ArgumentOutOfRangeException e) { Console.WriteLine("NAT_TRAP:" + e.Message); }',
            )
            self.assertIn("NAT_TRAP:", nat_out)
            self.assertIn("violates Dafny nat boundary", nat_out)

    @unittest.skipIf(any(t is None for t in _resolve_java_tools()), "JDK (java/javac) not available")
    def test_java_traps_overflow_and_negative_nat(self) -> None:
        java_bin, javac_bin = _resolve_java_tools()
        assert java_bin and javac_bin
        with tempfile.TemporaryDirectory(prefix="witness_java_bound_") as tmp:
            tmp_path = Path(tmp)
            mul_dfy = tmp_path / "mul_int.dfy"
            mul_dfy.write_text(MUL_INT_DFY)
            nat_dfy = tmp_path / "double_nat.dfy"
            nat_dfy.write_text(DOUBLE_NAT_DFY)
            out_dir = tmp_path / "dist"

            for label, dfy_path, driver_src, expected in [
                (
                    "mul",
                    mul_dfy,
                    """import witness.verified.MulInt;
public class Driver {
  public static void main(String[] args) {
    if (MulInt.mulInt(6L, 7L) != 42L) throw new AssertionError("bad");
    try {
      MulInt.mulInt(1L << 40, 1L << 40);
      System.out.println("NO_TRAP");
    } catch (ArithmeticException e) {
      System.out.println("OVERFLOW_TRAP");
    }
  }
}
""",
                    "OVERFLOW_TRAP",
                ),
                (
                    "nat",
                    nat_dfy,
                    """import witness.verified.DoubleNat;
public class Driver {
  public static void main(String[] args) {
    if (DoubleNat.doubleNat(21L) != 42L) throw new AssertionError("bad");
    try {
      DoubleNat.doubleNat(-1L);
      System.out.println("NO_TRAP");
    } catch (IllegalArgumentException e) {
      System.out.println("NAT_TRAP:" + e.getMessage());
    }
  }
}
""",
                    "NAT_TRAP:",
                ),
            ]:
                r = build_verified(dfy_path, target="java", out_dir=out_dir)
                self.assertTrue(r.success, msg=f"{label}: {r.error}")
                assert r.artifact_dir is not None
                src_root = r.artifact_dir / "src" / "main" / "java"
                cls_dir = tmp_path / f"cls_{label}"
                cls_dir.mkdir()
                driver = tmp_path / f"drv_{label}" / "Driver.java"
                driver.parent.mkdir()
                driver.write_text(driver_src)
                java_files = [str(p) for p in src_root.rglob("*.java")] + [str(driver)]
                comp = subprocess.run([javac_bin, "--release", "17", "-d", str(cls_dir), *java_files], capture_output=True, text=True)
                self.assertEqual(comp.returncode, 0, msg=comp.stdout + comp.stderr)
                run = subprocess.run([java_bin, "-cp", str(cls_dir), "Driver"], capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, msg=run.stdout + run.stderr)
                self.assertIn(expected, run.stdout.strip())


@unittest.skipIf(_resolve_dafny() is None, "Pinned Dafny binary not available")
class TestCrossTargetParityLive(unittest.TestCase):
    def test_euc_div_mod_parity_across_all_available_targets(self) -> None:
        vectors = _build_vectors()
        with tempfile.TemporaryDirectory(prefix="witness_parity_") as tmp:
            tmp_path = Path(tmp)
            dfy = tmp_path / "euc_div_mod.dfy"
            dfy.write_text(EUC_DIV_MOD_DFY)
            out_dir = tmp_path / "dist"

            # 1. Python reference
            r_py = build_verified(dfy, target="py", out_dir=out_dir)
            self.assertTrue(r_py.success, msg=r_py.error)
            assert r_py.wrapper_path is not None
            spec = importlib.util.spec_from_file_location("euc_py", r_py.wrapper_path)
            assert spec and spec.loader
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            expected = [list(mod.euc_div_mod(a, b)) for a, b in vectors]
            # Sanity-check Euclidean invariant on Python reference.
            for (a, b), (q, rem) in zip(vectors, expected):
                self.assertEqual(a, q * b + rem)
                self.assertGreaterEqual(rem, 0)
                self.assertLess(rem, abs(b))

            checked_targets = ["py"]

            # 2. JS/TS (Node)
            node = _resolve_bin("node")
            if node:
                r_js = build_verified(dfy, target="js", out_dir=out_dir)
                self.assertTrue(r_js.success, msg=r_js.error)
                assert r_js.wrapper_path is not None
                vec_json = json.dumps(vectors)
                proc = subprocess.run(
                    [
                        node,
                        "--input-type=module",
                        "-e",
                        f'import {{ eucDivMod }} from "{r_js.wrapper_path.as_uri()}"; '
                        f'const vs = {vec_json}; '
                        f'console.log(JSON.stringify(vs.map(([a, b]) => eucDivMod(BigInt(a), BigInt(b)).map(Number))));',
                    ],
                    capture_output=True,
                    text=True,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
                self.assertEqual(json.loads(proc.stdout.strip()), expected, msg="JS parity mismatch")
                checked_targets.append("js")

            # 3. Go
            go_bin = _resolve_bin("go", "/opt/homebrew/bin/go")
            if go_bin:
                r_go = build_verified(dfy, target="go", out_dir=out_dir)
                self.assertTrue(r_go.success, msg=r_go.error)
                assert r_go.artifact_dir is not None
                pairs = ", ".join(f"{{{a}, {b}}}" for a, b in vectors)
                (r_go.artifact_dir / "parity_test.go").write_text(
                    f"""package eucdivmod

import (
	"fmt"
	"testing"
)

func TestParity(t *testing.T) {{
	vs := [][2]int64{{{pairs}}}
	var parts []string
	for _, v := range vs {{
		q, r := EucDivMod(v[0], v[1])
		parts = append(parts, fmt.Sprintf("[%d,%d]", q, r))
	}}
	out := "["
	for i, p := range parts {{
		if i > 0 {{
			out += ","
		}}
		out += p
	}}
	out += "]"
	t.Log("PARITY:" + out)
}}
"""
                )
                proc = subprocess.run([go_bin, "test", "-v", "./..."], cwd=r_go.artifact_dir, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
                line = next(l for l in proc.stdout.splitlines() if "PARITY:" in l)
                got = json.loads(line.split("PARITY:", 1)[1].strip())
                self.assertEqual(got, expected, msg="Go parity mismatch")
                checked_targets.append("go")

            # 4. C#
            dotnet = _resolve_bin("dotnet", str(Path.home() / ".dotnet/dotnet"))
            if dotnet:
                r_cs = build_verified(dfy, target="cs", out_dir=out_dir)
                self.assertTrue(r_cs.success, msg=r_cs.error)
                assert r_cs.artifact_dir is not None
                app = tmp_path / "cs_parity"
                app.mkdir()
                tfm = "net10.0"
                for line in (r_cs.artifact_dir / "EucDivMod.csproj").read_text().splitlines():
                    if "<TargetFramework>" in line:
                        tfm = line.strip().replace("<TargetFramework>", "").replace("</TargetFramework>", "")
                (app / "App.csproj").write_text(
                    f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>{tfm}</TargetFramework>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>enable</Nullable>
  </PropertyGroup>
  <ItemGroup>
    <ProjectReference Include="{r_cs.artifact_dir / 'EucDivMod.csproj'}" />
  </ItemGroup>
</Project>
"""
                )
                pairs = ", ".join(f"({a}L, {b}L)" for a, b in vectors)
                (app / "Program.cs").write_text(
                    f"""using System;
using System.Collections.Generic;
using Witness.Verified;
class P {{
  static void Main() {{
    var vs = new (long, long)[] {{ {pairs} }};
    var parts = new List<string>();
    foreach (var (a, b) in vs) {{
      var (q, r) = EucDivModVerified.EucDivMod(a, b);
      parts.Add($"[{{q}},{{r}}]");
    }}
    Console.WriteLine("[" + string.Join(",", parts) + "]");
  }}
}}
"""
                )
                proc = subprocess.run([dotnet, "run", "--project", str(app / "App.csproj")], capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
                self.assertEqual(json.loads(proc.stdout.strip().splitlines()[-1]), expected, msg="C# parity mismatch")
                checked_targets.append("cs")

            # 5. Rust
            cargo = _resolve_bin("cargo", str(Path.home() / ".cargo/bin/cargo"))
            if cargo:
                r_rs = build_verified(dfy, target="rs", out_dir=out_dir)
                self.assertTrue(r_rs.success, msg=r_rs.error)
                assert r_rs.artifact_dir is not None
                harness = tmp_path / "rs_parity"
                (harness / "src").mkdir(parents=True)
                (harness / "Cargo.toml").write_text(
                    f"""[package]
name = "witness_euc_parity"
version = "0.1.0"
edition = "2021"

[dependencies]
witness_euc_div_mod = {{ path = "{r_rs.artifact_dir}" }}
"""
                )
                checks = "\n".join(
                    f"    assert_eq!(euc_div_mod({a}, {b}), ({q}, {rem}));"
                    for (a, b), (q, rem) in zip(vectors, expected)
                )
                (harness / "src" / "lib.rs").write_text(
                    f"#[test]\nfn parity() {{\n    use witness_euc_div_mod::euc_div_mod;\n{checks}\n}}\n"
                )
                proc = subprocess.run([cargo, "test"], cwd=harness, capture_output=True, text=True)
                self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
                checked_targets.append("rs")

            # 6. Java
            java_bin, javac_bin = _resolve_java_tools()
            if java_bin and javac_bin:
                r_java = build_verified(dfy, target="java", out_dir=out_dir)
                self.assertTrue(r_java.success, msg=r_java.error)
                assert r_java.artifact_dir is not None
                src_root = r_java.artifact_dir / "src" / "main" / "java"
                cls_dir = tmp_path / "java_parity_cls"
                cls_dir.mkdir()
                driver = tmp_path / "java_parity_src" / "Driver.java"
                driver.parent.mkdir()
                pairs = ", ".join(f"{{{a}L, {b}L}}" for a, b in vectors)
                driver.write_text(
                    f"""import witness.verified.EucDivMod;
public class Driver {{
  public static void main(String[] args) {{
    long[][] vs = {{{pairs}}};
    StringBuilder sb = new StringBuilder("[");
    for (int i = 0; i < vs.length; i++) {{
      if (i > 0) sb.append(",");
      var res = EucDivMod.eucDivMod(vs[i][0], vs[i][1]);
      sb.append("[").append(res.q()).append(",").append(res.rem()).append("]");
    }}
    sb.append("]");
    System.out.println(sb.toString());
  }}
}}
"""
                )
                java_files = [str(p) for p in src_root.rglob("*.java")] + [str(driver)]
                comp = subprocess.run([javac_bin, "--release", "17", "-d", str(cls_dir), *java_files], capture_output=True, text=True)
                self.assertEqual(comp.returncode, 0, msg=comp.stdout + comp.stderr)
                run = subprocess.run([java_bin, "-cp", str(cls_dir), "Driver"], capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, msg=run.stdout + run.stderr)
                self.assertEqual(json.loads(run.stdout.strip()), expected, msg="Java parity mismatch")
                checked_targets.append("java")

            self.assertIn("py", checked_targets)
            self.assertGreaterEqual(len(checked_targets), 2)


@unittest.skipIf(_resolve_dafny() is None, "Pinned Dafny binary not available")
class TestTCBMetadataInManifestsAndAttestations(unittest.TestCase):
    def test_jvm_bundle_and_build_attestations_embed_valid_tcb(self) -> None:
        jvm_schema = json.loads(_MANIFEST_SCHEMA_PATH.read_text())
        dotnet_schema = json.loads(_DOTNET_MANIFEST_SCHEMA_PATH.read_text())
        att_schema = json.loads(_BUILD_ATTESTATION_SCHEMA_PATH.read_text())

        with tempfile.TemporaryDirectory(prefix="witness_tcb_") as tmp:
            tmp_path = Path(tmp)
            keys_dir = tmp_path / "keys"
            priv = keys_dir / "ed25519.pem"
            pub = keys_dir / "ed25519.pub.pem"
            generate_signing_keypair(priv, pub, algorithm="ed25519")

            post_dfy = tmp_path / "post_transaction.dfy"
            post_dfy.write_text(TUPLE_DFY)

            # 1. Signed JVM bundle
            _, javac_bin = _resolve_java_tools()
            if javac_bin:
                bundle_dir = tmp_path / "jvm_bundle"
                res = build_jvm_bundle([post_dfy], out_dir=bundle_dir, signing_key=priv)
                self.assertTrue(res.success, msg=res.error)
                assert res.manifest_path and res.sig_path
                manifest = json.loads(res.manifest_path.read_text())
                _assert_valid_schema_doc(manifest, jvm_schema)
                tcb = manifest["trusted_computing_base"]
                self.assertEqual(tcb["target_runtime"], "jvm")
                self.assertEqual(tcb["integer_boundary"]["model"], "arbitrary_precision")
                self.assertIn("jvm_bytecode_constant_pool_scan", tcb["gates_enforced"])
                self.assertIn("llm_drafting", tcb["not_in_tcb"])
                self.assertTrue(tcb["verifier"]["binary_fingerprint"])

                # Also present inside signed DSSE statement predicate
                sig_obj = json.loads(res.sig_path.read_text())
                stmt = json.loads(base64.b64decode(sig_obj["dsseEnvelope"]["payload"]).decode("utf-8"))
                self.assertEqual(stmt["predicate"]["trusted_computing_base"], tcb)

                ver = verify_bundle(bundle_dir, public_key=pub)
                self.assertTrue(ver.valid, msg="\n".join(ver.errors))

            # 2. Signed .NET bundle (when dotnet SDK available)
            if _resolve_bin("dotnet", str(Path.home() / ".dotnet/dotnet")):
                ec_priv = keys_dir / "p256.pem"
                ec_pub = keys_dir / "p256.pub.pem"
                generate_signing_keypair(ec_priv, ec_pub, algorithm="ecdsa-p256")
                dn_dir = tmp_path / "dotnet_bundle"
                dn_res = build_dotnet_bundle([post_dfy], out_dir=dn_dir, signing_key=ec_priv)
                self.assertTrue(dn_res.success, msg=dn_res.error)
                assert dn_res.manifest_path
                dn_manifest = json.loads(dn_res.manifest_path.read_text())
                _assert_valid_schema_doc(dn_manifest, dotnet_schema)
                self.assertEqual(dn_manifest["trusted_computing_base"]["integer_boundary"]["model"], "arbitrary_precision")
                self.assertIn("ecma335_cli_metadata_scan", dn_manifest["trusted_computing_base"]["gates_enforced"])
                dn_ver = verify_bundle(dn_dir, public_key=ec_pub)
                self.assertTrue(dn_ver.valid, msg="\n".join(dn_ver.errors))

            # 3. Signed JS, Go & Rust build attestations
            out_dir = tmp_path / "builds"
            for target, expected_model, expected_width, expected_overflow, expected_shim in [
                ("js", "checked_safe_integer_53bit", 53, "trap_range_error", "witness_js_checked_safe_int_wrapper"),
                ("go", "checked_signed_64bit", 64, "trap_panic", "witness_go_checked_int64_wrapper"),
                ("rs", "checked_signed_64bit", 64, "trap_panic_or_c_abort", "witness_c_abi_abort_wrapper"),
            ]:
                br = build_verified(post_dfy, target=target, out_dir=out_dir)
                self.assertTrue(br.success, msg=br.error)
                att_path = attest_build_result(br, dfy_path=post_dfy, signing_key=priv)
                ver = verify_build_attestation(att_path, public_key=pub)
                self.assertTrue(ver.valid, msg="\n".join(ver.errors))
                assert ver.manifest is not None
                _assert_valid_schema_doc(ver.manifest, att_schema)
                tcb = ver.manifest["trusted_computing_base"]
                self.assertEqual(tcb["target_runtime"], target)
                self.assertEqual(tcb["integer_boundary"]["model"], expected_model)
                self.assertEqual(tcb["integer_boundary"]["width_bits"], expected_width)
                self.assertEqual(tcb["integer_boundary"]["overflow_behavior"], expected_overflow)
                self.assertIn(expected_shim, tcb["wrapper_shims"])


if __name__ == "__main__":
    unittest.main()
