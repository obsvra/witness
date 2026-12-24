"""Idiomatic native-target wrappers for Go, Rust, C#, and Java (`witness build`).

Takes Dafny 4.11.0's verified compiler output (`dafny translate go|rs|cs|java
--include-runtime`) and emits self-contained, idiomatic host-language packages
that completely hide Dafny runtime internals (`_dafny.Int`, `Sequence`,
`BigInteger`, `DafnyInt`, `Rc<...>`, `DafnySequence`):

  - `go`:   Self-contained Go module (`go.mod` + `<snake>.go` + `internal/`) with
            native `int64`, `bool`, `string`, `[]T`, idiomatic multiple returns
            for tuples, typed string enums, structs, and sum-type interfaces.
  - `rs`:   Self-contained Cargo library crate (`Cargo.toml` + `src/lib.rs` +
            `src/compiled.rs` + bundled `runtime/`) with native `i64`, `bool`,
            `String`/`&str`, `Vec<T>`, tuples, `pub enum` / `pub struct`, plus
            optional C-ABI `extern "C"` FFI + `<snake>.h` header for scalar and
            scalar-tuple functions (ready for C/C++ linking).
  - `cs`:   Self-contained .NET class library (`<Method>.csproj` + `<Method>.cs`
            + `DafnyCompiled.cs`) with native `long`, `bool`, `string`, `T[]`,
            ValueTuples, `enum`, `readonly record struct`, and `abstract record`
            discriminated unions — zero NuGet dependencies.
  - `java`: Self-contained Maven/Java 17+ library (`pom.xml` +
            `src/main/java/witness/verified/<Method>.java` + relocated internal
            package + bundled `dafny/` runtime) with native `long`, `boolean`,
            `String`, `List<T>`, `record` tuple results, `enum`, `record`, and
            Java 17 `sealed interface` algebraic types — zero external JARs.
"""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from witness.dafny_runner import default_dafny_timeout
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from witness.build import BuildResult, DatatypeDef, ExportedSignature


def _split_top_level_commas(text: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    buf: list[str] = []
    for ch in text:
        if ch in "(<":
            depth += 1
        elif ch in ")>":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf).strip())
    return [p for p in parts if p]


def _parse_tuple_types(dafny_type: str) -> list[str] | None:
    t = dafny_type.strip()
    if not (t.startswith("(") and t.endswith(")")):
        return None
    parts = _split_top_level_commas(t[1:-1].strip())
    return parts if len(parts) >= 2 else None


def _pascal_case(name: str) -> str:
    if not name:
        return name
    parts = re.split(r"[_\-\s]+", name)
    return "".join(p[:1].upper() + p[1:] for p in parts if p)


def _snake_case(name: str) -> str:
    s = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", name)
    return re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", s).lower()


def _camel_case(name: str) -> str:
    pascal = _pascal_case(name)
    return pascal[:1].lower() + pascal[1:] if pascal else pascal


_JAVA_KEYWORDS = frozenset({
    "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char",
    "class", "const", "continue", "default", "do", "double", "else", "enum",
    "extends", "final", "finally", "float", "for", "goto", "if", "implements",
    "import", "instanceof", "int", "interface", "long", "native", "new",
    "package", "private", "protected", "public", "return", "short", "static",
    "strictfp", "super", "switch", "synchronized", "this", "throw", "throws",
    "transient", "try", "void", "volatile", "while", "var", "yield", "record",
    "sealed", "permits", "non-sealed", "true", "false", "null",
})


def _java_ident(name: str) -> str:
    return f"{name}_" if name in _JAVA_KEYWORDS else name


# ===========================================================================
# 1. Go target (`--target go`)
# ===========================================================================


def _dafny_type_to_go(dafny_type: str | None, dt_names: set[str]) -> str:
    if not dafny_type:
        return ""
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        return "(" + ", ".join(_dafny_type_to_go(el, dt_names) for el in tup) + ")"
    if t in ("nat", "int"):
        return "int64"
    if t == "bool":
        return "bool"
    if t == "real":
        return "float64"
    if t == "string":
        return "string"
    if t.startswith("seq<") and t.endswith(">"):
        return "[]" + _dafny_type_to_go(t[4:-1], dt_names)
    if t in dt_names:
        return t
    return "any"


def _go_dafny_assert_type(dafny_type: str, dt_names: set[str]) -> str:
    t = dafny_type.strip()
    if t in ("nat", "int"):
        return "_dafny.Int"
    if t == "bool":
        return "bool"
    if t == "string" or (t.startswith("seq<") and t.endswith(">")):
        return "_dafny.Sequence"
    if _parse_tuple_types(t) is not None:
        return "_dafny.Tuple"
    if t in dt_names:
        return f"compiled.{t}"
    return "interface{}"


def _go_to_dafny_expr(var_expr: str, dafny_type: str, dt_map: dict[str, "DatatypeDef"]) -> str:
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        args = ", ".join(_go_to_dafny_expr(f"{var_expr}_{i}", el, dt_map) for i, el in enumerate(tup))
        return f"_dafny.TupleOf({args})"
    if t == "nat":
        return f"witnessCheckedNat({var_expr})"
    if t == "int":
        return f"_dafny.IntOfInt64({var_expr})"
    if t == "bool":
        return var_expr
    if t == "string":
        return f"_dafny.UnicodeSeqOfUtf8Bytes({var_expr})"
    if t.startswith("seq<") and t.endswith(">"):
        inner = t[4:-1].strip()
        return f"func() _dafny.Sequence {{ items := make([]interface{{}}, len({var_expr})); for i, x := range {var_expr} {{ items[i] = {_go_to_dafny_expr('x', inner, dt_map)} }}; return _dafny.SeqOf(items...) }}()"
    if t in dt_map:
        return f"toDafny{t}({var_expr})"
    return var_expr


def _go_from_dafny_expr(var_expr: str, dafny_type: str, dt_map: dict[str, "DatatypeDef"]) -> str:
    t = dafny_type.strip()
    dt_names = set(dt_map)
    if t in ("nat", "int"):
        return f"witnessCheckedInt64({var_expr})"
    if t == "bool":
        return var_expr
    if t == "string":
        return f"({var_expr}).VerbatimString(false)"
    if t.startswith("seq<") and t.endswith(">"):
        inner = t[4:-1].strip()
        go_inner = _dafny_type_to_go(inner, dt_names)
        assert_t = _go_dafny_assert_type(inner, dt_names)
        elem_conv = _go_from_dafny_expr(f"({var_expr}).Select(i).({assert_t})", inner, dt_map)
        return (
            f"func() []{go_inner} {{ "
            f"n := ({var_expr}).Cardinality(); "
            f"out := make([]{go_inner}, n); "
            f"for i := uint32(0); i < n; i++ {{ out[i] = {elem_conv} }}; "
            f"return out }}()"
        )
    if t in dt_map:
        return f"fromDafny{t}({var_expr})"
    return var_expr


def _render_go_datatypes(datatypes: list["DatatypeDef"]) -> str:
    if not datatypes:
        return ""
    dt_map = {dt.name: dt for dt in datatypes}
    dt_names = set(dt_map)
    blocks: list[str] = []

    for dt in datatypes:
        if dt.is_enum:
            lines = [f"type {dt.name} string", "", "const ("]
            for v in dt.variants:
                lines.append(f'\t{dt.name}{v.name} {dt.name} = "{v.name}"')
            lines.append(")")
            blocks.append("\n".join(lines))

            to_lines = [f"func toDafny{dt.name}(v {dt.name}) compiled.{dt.name} {{", "\tswitch v {"]
            for v in dt.variants:
                to_lines.append(f"\tcase {dt.name}{v.name}:")
                to_lines.append(f"\t\treturn compiled.Companion_{dt.name}_.Create_{v.name}_()")
            to_lines.append(f'\tdefault:\n\t\tpanic(fmt.Sprintf("unknown {dt.name}: %q", v))')
            to_lines.append("\t}\n}")
            blocks.append("\n".join(to_lines))

            from_lines = [f"func fromDafny{dt.name}(v compiled.{dt.name}) {dt.name} {{"]
            for v in dt.variants:
                from_lines.append(f"\tif v.Is_{v.name}() {{ return {dt.name}{v.name} }}")
            from_lines.append(f'\tpanic(fmt.Sprintf("unexpected Dafny {dt.name}: %v", v))')
            from_lines.append("}")
            blocks.append("\n".join(from_lines))

        elif dt.is_single_record:
            v = dt.variants[0]
            lines = [f"type {dt.name} struct {{"]
            for fn, ft in v.fields:
                lines.append(f"\t{_pascal_case(fn)} {_dafny_type_to_go(ft, dt_names)}")
            lines.append("}")
            blocks.append("\n".join(lines))

            ctor_args = ", ".join(_go_to_dafny_expr(f"v.{_pascal_case(fn)}", ft, dt_map) for fn, ft in v.fields)
            blocks.append(
                f"func toDafny{dt.name}(v {dt.name}) compiled.{dt.name} {{\n"
                f"\treturn compiled.Companion_{dt.name}_.Create_{v.name}_({ctor_args})\n"
                f"}}"
            )
            inits = ", ".join(
                f"{_pascal_case(fn)}: {_go_from_dafny_expr(f'v.Dtor_{fn}()', ft, dt_map)}" for fn, ft in v.fields
            )
            blocks.append(
                f"func fromDafny{dt.name}(v compiled.{dt.name}) {dt.name} {{\n"
                f"\treturn {dt.name}{{{inits}}}\n"
                f"}}"
            )
        else:
            blocks.append(f"type {dt.name} interface {{\n\tis{dt.name}()\n}}")
            for v in dt.variants:
                struct_name = f"{dt.name}{v.name}"
                lines = [f"type {struct_name} struct {{"]
                for fn, ft in v.fields:
                    lines.append(f"\t{_pascal_case(fn)} {_dafny_type_to_go(ft, dt_names)}")
                lines.append("}")
                lines.append(f"func ({struct_name}) is{dt.name}() {{}}")
                blocks.append("\n".join(lines))

            to_lines = [f"func toDafny{dt.name}(v {dt.name}) compiled.{dt.name} {{", "\tswitch x := v.(type) {"]
            for v in dt.variants:
                struct_name = f"{dt.name}{v.name}"
                args = ", ".join(_go_to_dafny_expr(f"x.{_pascal_case(fn)}", ft, dt_map) for fn, ft in v.fields)
                to_lines.append(f"\tcase {struct_name}:")
                to_lines.append(f"\t\treturn compiled.Companion_{dt.name}_.Create_{v.name}_({args})")
            to_lines.append(f'\tdefault:\n\t\tpanic(fmt.Sprintf("unexpected {dt.name}: %T", v))')
            to_lines.append("\t}\n}")
            blocks.append("\n".join(to_lines))

            from_lines = [f"func fromDafny{dt.name}(v compiled.{dt.name}) {dt.name} {{"]
            for v in dt.variants:
                struct_name = f"{dt.name}{v.name}"
                inits = ", ".join(
                    f"{_pascal_case(fn)}: {_go_from_dafny_expr(f'v.Dtor_{fn}()', ft, dt_map)}" for fn, ft in v.fields
                )
                from_lines.append(f"\tif v.Is_{v.name}() {{ return {struct_name}{{{inits}}} }}")
            from_lines.append(f'\tpanic(fmt.Sprintf("unexpected Dafny {dt.name}: %v", v))')
            from_lines.append("}")
            blocks.append("\n".join(from_lines))

    return "\n\n".join(blocks) + "\n\n"


def _render_go_wrapper(
    sig: "ExportedSignature",
    *,
    module_path: str,
    pkg_name: str,
    source_name: str,
    source_sha256: str,
    toolchain: str,
) -> str:
    dt_map = {dt.name: dt for dt in sig.datatypes}
    dt_names = set(dt_map)
    go_fn = _pascal_case(sig.method_name)
    go_params = ", ".join(f"{name} {_dafny_type_to_go(dtype, dt_names)}" for name, dtype in sig.params)
    go_ret = _dafny_type_to_go(sig.return_type, dt_names)
    ret_sig = f" {go_ret}" if go_ret else ""
    call_args = ", ".join(_go_to_dafny_expr(name, dtype, dt_map) for name, dtype in sig.params)

    dt_block = _render_go_datatypes(sig.datatypes)

    tup = _parse_tuple_types(sig.return_type) if sig.return_type else None
    if tup is not None and sig.is_multi_return:
        raw_vars = ", ".join(f"raw{i}" for i in range(len(tup)))
        ret_exprs = [_go_from_dafny_expr(f"raw{i}", el, dt_map) for i, el in enumerate(tup)]
        body = (
            f"\t{raw_vars} := compiled.Companion_Default___.{sig.method_name}({call_args})\n"
            f"\treturn {', '.join(ret_exprs)}"
        )
    elif tup is not None:
        ret_exprs = []
        for i, el in enumerate(tup):
            assert_t = _go_dafny_assert_type(el, dt_names)
            ret_exprs.append(_go_from_dafny_expr(f"(*raw.IndexInt({i})).({assert_t})", el, dt_map))
        body = (
            f"\traw := compiled.Companion_Default___.{sig.method_name}({call_args})\n"
            f"\treturn {', '.join(ret_exprs)}"
        )
    elif sig.return_type:
        body = (
            f"\traw := compiled.Companion_Default___.{sig.method_name}({call_args})\n"
            f"\treturn {_go_from_dafny_expr('raw', sig.return_type, dt_map)}"
        )
    else:
        body = f"\tcompiled.Companion_Default___.{sig.method_name}({call_args})"

    combined_code = dt_block + "\n" + body
    uses_checked_i64 = "witnessCheckedInt64(" in combined_code
    uses_checked_nat = "witnessCheckedNat(" in combined_code

    needs_fmt = any(dt.is_enum or not dt.is_single_record for dt in sig.datatypes)
    imports = []
    if needs_fmt or uses_checked_i64 or uses_checked_nat:
        imports.append('\t"fmt"')
    if uses_checked_i64:
        imports.append('\t"math"')
    imports.append(f'\t_dafny "{module_path}/internal/dafny"')
    imports.append(f'\tcompiled "{module_path}/internal/compiled"')

    helper_parts: list[str] = []
    if uses_checked_i64:
        helper_parts.append(
            "var (\n"
            "\twitnessMinInt64 = _dafny.IntOfInt64(math.MinInt64)\n"
            "\twitnessMaxInt64 = _dafny.IntOfInt64(math.MaxInt64)\n"
            ")\n\n"
            "func witnessCheckedInt64(v _dafny.Int) int64 {\n"
            "\tif v.Cmp(witnessMinInt64) < 0 || v.Cmp(witnessMaxInt64) > 0 {\n"
            '\t\tpanic(fmt.Sprintf("witness: Dafny integer %s overflows int64 boundary", v.String()))\n'
            "\t}\n"
            "\treturn v.Int64()\n"
            "}\n"
        )
    if uses_checked_nat:
        helper_parts.append(
            "func witnessCheckedNat(v int64) _dafny.Int {\n"
            "\tif v < 0 {\n"
            '\t\tpanic(fmt.Sprintf("witness: negative value %d violates Dafny nat boundary", v))\n'
            "\t}\n"
            "\treturn _dafny.IntOfInt64(v)\n"
            "}\n"
        )
    helper_block = ("\n".join(helper_parts) + "\n") if helper_parts else ""

    return f"""// Formally verified against its Dafny contract (`{go_fn}`) exported by Witness.
// Source:    {source_name} (sha256:{source_sha256[:16]})
// Toolchain: {toolchain}
package {pkg_name}

import (
{chr(10).join(imports)}
)

var _ _dafny.Dummy__

{helper_block}{dt_block}// {go_fn} executes the formally verified Dafny `{sig.method_name}` implementation.
func {go_fn}({go_params}){ret_sig} {{
{body}
}}
"""


def build_go_verified(
    dfy_path: Path,
    sig: "ExportedSignature",
    *,
    resolved_out: Path,
    binary: Path | str,
    source_sha: str,
    toolchain: str,
) -> "BuildResult":
    from witness.build import BuildResult

    with tempfile.TemporaryDirectory(prefix="witness_build_go_") as tmp:
        tmp_path = Path(tmp)
        tmp_out = tmp_path / sig.python_name
        env = os.environ.copy()
        if shutil.which("goimports") is None:
            # Dafny invokes `goimports` purely for formatting after verification
            # & codegen; provide a safe no-op fallback if Go tools aren't on PATH.
            shim_dir = tmp_path / "_shim_bin"
            shim_dir.mkdir()
            gi = shim_dir / "goimports"
            gi.write_text("#!/bin/sh\nexit 0\n")
            gi.chmod(gi.stat().st_mode | stat.S_IEXEC)
            env["PATH"] = env.get("PATH", "") + ":" + str(shim_dir)

        cmd = [str(binary), "translate", "go", "--include-runtime", str(dfy_path), "--output", str(tmp_out)]
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=default_dafny_timeout())
        if proc.returncode != 0:
            err = (proc.stdout + "\n" + proc.stderr).strip()
            return BuildResult(
                success=False,
                target="go",
                method_name=sig.method_name,
                out_dir=resolved_out,
                error=f"Dafny Go verification/build failed (exit {proc.returncode}):\n{err}",
            )

        gen_src = tmp_path / f"{sig.python_name}-go" / "src"
        pkg_name = sig.python_name.replace("_", "")
        module_path = f"witness/verified/{sig.python_name}"
        dest_dir = resolved_out / f"{sig.python_name}_go"
        if dest_dir.exists():
            shutil.rmtree(dest_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)

        # Copy runtime packages under internal/ and rewrite bare imports to module-local paths.
        internal_dir = dest_dir / "internal"
        shutil.copytree(gen_src / "dafny", internal_dir / "dafny")
        sys_dir = internal_dir / "System_"
        shutil.copytree(gen_src / "System_", sys_dir)
        for go_file in sys_dir.glob("*.go"):
            text = go_file.read_text().replace('_dafny "dafny"', f'_dafny "{module_path}/internal/dafny"')
            go_file.write_text(text)

        compiled_dir = internal_dir / "compiled"
        compiled_dir.mkdir(parents=True, exist_ok=True)
        raw_go = (gen_src / f"{sig.python_name}.go").read_text()
        raw_go = re.sub(r"^package\s+\w+", "package compiled", raw_go, count=1, flags=re.MULTILINE)
        raw_go = raw_go.replace('_dafny "dafny"', f'_dafny "{module_path}/internal/dafny"')
        raw_go = raw_go.replace('m__System "System_"', f'm__System "{module_path}/internal/System_"')
        (compiled_dir / "compiled.go").write_text(raw_go)

        go_mod = dest_dir / "go.mod"
        go_mod.write_text(f"module {module_path}\n\ngo 1.21\n")

        wrapper_path = dest_dir / f"{sig.python_name}.go"
        wrapper_path.write_text(
            _render_go_wrapper(
                sig,
                module_path=module_path,
                pkg_name=pkg_name,
                source_name=dfy_path.name,
                source_sha256=source_sha,
                toolchain=toolchain,
            )
        )

        return BuildResult(
            success=True,
            target="go",
            method_name=sig.method_name,
            out_dir=resolved_out,
            wrapper_path=wrapper_path,
            artifact_dir=dest_dir,
            artifacts=[wrapper_path, go_mod, internal_dir],
        )


# ===========================================================================
# 2. C# target (`--target cs`)
# ===========================================================================


def _detect_dotnet_tfm() -> str:
    dotnet = shutil.which("dotnet") or ("/opt/homebrew/bin/dotnet" if Path("/opt/homebrew/bin/dotnet").exists() else None)
    if dotnet:
        try:
            proc = subprocess.run([dotnet, "--version"], capture_output=True, text=True, timeout=5)
            if proc.returncode == 0:
                major = proc.stdout.strip().split(".", 1)[0]
                if major.isdigit() and int(major) >= 8:
                    return f"net{major}.0"
        except (OSError, subprocess.SubprocessError):
            pass
    return "net8.0"


def _dafny_type_to_cs(dafny_type: str | None, dt_names: set[str]) -> str:
    if not dafny_type:
        return "void"
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        return "(" + ", ".join(_dafny_type_to_cs(el, dt_names) for el in tup) + ")"
    if t in ("nat", "int"):
        return "long"
    if t == "bool":
        return "bool"
    if t == "real":
        return "double"
    if t == "string":
        return "string"
    if t.startswith("seq<") and t.endswith(">"):
        return _dafny_type_to_cs(t[4:-1], dt_names) + "[]"
    if t in dt_names:
        return t
    return "object"


def _cs_dafny_type(dafny_type: str, dt_names: set[str]) -> str:
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        inner = ", ".join(_cs_dafny_type(el, dt_names) for el in tup)
        return f"_System._ITuple{len(tup)}<{inner}>"
    if t in ("nat", "int"):
        return "BigInteger"
    if t == "bool":
        return "bool"
    if t == "string":
        return "Dafny.ISequence<Dafny.Rune>"
    if t.startswith("seq<") and t.endswith(">"):
        return f"Dafny.ISequence<{_cs_dafny_type(t[4:-1], dt_names)}>"
    if t in dt_names:
        return f"_module._I{t}"
    return "object"


def _cs_to_dafny_expr(var_expr: str, dafny_type: str, dt_map: dict[str, "DatatypeDef"]) -> str:
    t = dafny_type.strip()
    dt_names = set(dt_map)
    tup = _parse_tuple_types(t)
    if tup is not None:
        targs = ", ".join(_cs_dafny_type(el, dt_names) for el in tup)
        args = ", ".join(_cs_to_dafny_expr(f"{var_expr}.Item{i + 1}", el, dt_map) for i, el in enumerate(tup))
        return f"_System.Tuple{len(tup)}<{targs}>.create({args})"
    if t == "nat":
        return f"WitnessCheckedNat({var_expr})"
    if t == "int":
        return f"new BigInteger({var_expr})"
    if t == "bool":
        return var_expr
    if t == "string":
        return f"Dafny.Sequence<Dafny.Rune>.UnicodeFromString({var_expr})"
    if t.startswith("seq<") and t.endswith(">"):
        inner = t[4:-1].strip()
        cs_dt = _cs_dafny_type(inner, dt_names)
        return f"Dafny.Sequence<{cs_dt}>.FromArray(({var_expr}).Select(x => {_cs_to_dafny_expr('x', inner, dt_map)}).ToArray())"
    if t in dt_map:
        return f"ToDafny_{t}({var_expr})"
    return var_expr


def _cs_from_dafny_expr(var_expr: str, dafny_type: str | None, dt_map: dict[str, "DatatypeDef"]) -> str:
    if not dafny_type:
        return ""
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        elems = ", ".join(_cs_from_dafny_expr(f"({var_expr}).dtor__{i}", el, dt_map) for i, el in enumerate(tup))
        return f"({elems})"
    if t in ("nat", "int"):
        return f"WitnessCheckedInt64({var_expr})"
    if t == "bool":
        return var_expr
    if t == "string":
        return f"({var_expr}).ToVerbatimString(false)"
    if t.startswith("seq<") and t.endswith(">"):
        inner = t[4:-1].strip()
        return f"({var_expr}).Elements.Select(x => {_cs_from_dafny_expr('x', inner, dt_map)}).ToArray()"
    if t in dt_map:
        return f"FromDafny_{t}({var_expr})"
    return var_expr


def _render_cs_datatypes(datatypes: list["DatatypeDef"]) -> tuple[str, str]:
    if not datatypes:
        return "", ""
    dt_map = {dt.name: dt for dt in datatypes}
    dt_names = set(dt_map)
    type_blocks: list[str] = []
    helper_blocks: list[str] = []

    for dt in datatypes:
        if dt.is_enum:
            vals = ", ".join(v.name for v in dt.variants)
            type_blocks.append(f"  public enum {dt.name} {{ {vals} }}")

            to_cases = "\n".join(
                f"      {dt.name}.{v.name} => _module.{dt.name}.create_{v.name}()," for v in dt.variants
            )
            helper_blocks.append(
                f"    private static _module._I{dt.name} ToDafny_{dt.name}({dt.name} value) => value switch\n"
                f"    {{\n{to_cases}\n"
                f"      _ => throw new ArgumentOutOfRangeException(nameof(value), value, null),\n"
                f"    }};"
            )
            from_lines = [f"    private static {dt.name} FromDafny_{dt.name}(_module._I{dt.name} value)"]
            from_lines.append("    {")
            for v in dt.variants:
                from_lines.append(f"      if (value.is_{v.name}) return {dt.name}.{v.name};")
            from_lines.append(f'      throw new InvalidOperationException($"Unexpected Dafny {dt.name}: {{value}}");')
            from_lines.append("    }")
            helper_blocks.append("\n".join(from_lines))

        elif dt.is_single_record:
            v = dt.variants[0]
            fields_sig = ", ".join(f"{_dafny_type_to_cs(ft, dt_names)} {_pascal_case(fn)}" for fn, ft in v.fields)
            type_blocks.append(f"  public readonly record struct {dt.name}({fields_sig});")

            ctor_args = ", ".join(_cs_to_dafny_expr(f"value.{_pascal_case(fn)}", ft, dt_map) for fn, ft in v.fields)
            helper_blocks.append(
                f"    private static _module._I{dt.name} ToDafny_{dt.name}({dt.name} value) =>\n"
                f"      _module.{dt.name}.create_{v.name}({ctor_args});"
            )
            out_args = ", ".join(_cs_from_dafny_expr(f"value.dtor_{fn}", ft, dt_map) for fn, ft in v.fields)
            helper_blocks.append(
                f"    private static {dt.name} FromDafny_{dt.name}(_module._I{dt.name} value) =>\n"
                f"      new {dt.name}({out_args});"
            )
        else:
            rec_lines = [f"  public abstract record {dt.name}", "  {", f"    private {dt.name}() {{}}"]
            for v in dt.variants:
                fields_sig = ", ".join(f"{_dafny_type_to_cs(ft, dt_names)} {_pascal_case(fn)}" for fn, ft in v.fields)
                rec_lines.append(f"    public sealed record {v.name}({fields_sig}) : {dt.name};")
            rec_lines.append("  }")
            type_blocks.append("\n".join(rec_lines))

            to_cases_list = []
            for v in dt.variants:
                args = ", ".join(_cs_to_dafny_expr(f"x.{_pascal_case(fn)}", ft, dt_map) for fn, ft in v.fields)
                to_cases_list.append(f"      {dt.name}.{v.name} x => _module.{dt.name}.create_{v.name}({args}),")
            helper_blocks.append(
                f"    private static _module._I{dt.name} ToDafny_{dt.name}({dt.name} value) => value switch\n"
                f"    {{\n" + "\n".join(to_cases_list) + "\n"
                f"      _ => throw new ArgumentOutOfRangeException(nameof(value), value, null),\n"
                f"    }};"
            )
            from_lines = [f"    private static {dt.name} FromDafny_{dt.name}(_module._I{dt.name} value)"]
            from_lines.append("    {")
            for v in dt.variants:
                out_args = ", ".join(_cs_from_dafny_expr(f"value.dtor_{fn}", ft, dt_map) for fn, ft in v.fields)
                from_lines.append(f"      if (value.is_{v.name}) return new {dt.name}.{v.name}({out_args});")
            from_lines.append(f'      throw new InvalidOperationException($"Unexpected Dafny {dt.name}: {{value}}");')
            from_lines.append("    }")
            helper_blocks.append("\n".join(from_lines))

    return "\n\n".join(type_blocks) + "\n\n", "\n\n".join(helper_blocks) + "\n\n"


def _render_cs_wrapper(
    sig: "ExportedSignature",
    *,
    source_name: str,
    source_sha256: str,
    toolchain: str,
) -> str:
    dt_map = {dt.name: dt for dt in sig.datatypes}
    dt_names = set(dt_map)
    cs_method = _pascal_case(sig.method_name)
    cs_params = ", ".join(f"{_dafny_type_to_cs(dtype, dt_names)} {name}" for name, dtype in sig.params)
    cs_ret = _dafny_type_to_cs(sig.return_type, dt_names)
    call_args = ", ".join(_cs_to_dafny_expr(name, dtype, dt_map) for name, dtype in sig.params)
    type_block, helper_block = _render_cs_datatypes(sig.datatypes)

    tup = _parse_tuple_types(sig.return_type) if sig.return_type else None
    if tup is not None and sig.is_multi_return:
        out_args = [f"out var raw{i}" for i in range(len(tup))]
        all_args = ", ".join(([call_args] if call_args else []) + out_args)
        ret_exprs = [_cs_from_dafny_expr(f"raw{i}", el, dt_map) for i, el in enumerate(tup)]
        body = (
            f"      _module.__default.{sig.method_name}({all_args});\n"
            f"      return ({', '.join(ret_exprs)});"
        )
    elif sig.return_type:
        body = (
            f"      var raw = _module.__default.{sig.method_name}({call_args});\n"
            f"      return {_cs_from_dafny_expr('raw', sig.return_type, dt_map)};"
        )
    else:
        body = f"      _module.__default.{sig.method_name}({call_args});"

    combined_cs = helper_block + "\n" + body
    cs_boundary_helpers: list[str] = []
    if "WitnessCheckedInt64(" in combined_cs:
        cs_boundary_helpers.append(
            "    private static long WitnessCheckedInt64(BigInteger value)\n"
            "    {\n"
            "      if (value < long.MinValue || value > long.MaxValue)\n"
            '        throw new OverflowException($"witness: Dafny integer {value} overflows Int64 boundary");\n'
            "      return (long)value;\n"
            "    }"
        )
    if "WitnessCheckedNat(" in combined_cs:
        cs_boundary_helpers.append(
            "    private static BigInteger WitnessCheckedNat(long value)\n"
            "    {\n"
            "      if (value < 0)\n"
            '        throw new ArgumentOutOfRangeException(nameof(value), value, "witness: negative value violates Dafny nat boundary");\n'
            "      return new BigInteger(value);\n"
            "    }"
        )
    cs_boundary_block = ("\n\n".join(cs_boundary_helpers) + "\n\n") if cs_boundary_helpers else ""

    return f"""// Formally verified against its Dafny contract (`{cs_method}`) exported by Witness.
// Source:    {source_name} (sha256:{source_sha256[:16]})
// Toolchain: {toolchain}

#nullable enable
using System;
using System.Linq;
using System.Numerics;

namespace Witness.Verified
{{
{type_block}  public static class {cs_method}Verified
  {{
{cs_boundary_block}{helper_block}    public static {cs_ret} {cs_method}({cs_params})
    {{
{body}
    }}
  }}
}}
"""


def build_cs_verified(
    dfy_path: Path,
    sig: "ExportedSignature",
    *,
    resolved_out: Path,
    binary: Path | str,
    source_sha: str,
    toolchain: str,
) -> "BuildResult":
    from witness.build import BuildResult

    with tempfile.TemporaryDirectory(prefix="witness_build_cs_") as tmp:
        tmp_path = Path(tmp)
        tmp_out = tmp_path / sig.python_name
        cmd = [str(binary), "translate", "cs", "--include-runtime", str(dfy_path), "--output", str(tmp_out)]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=default_dafny_timeout())
        if proc.returncode != 0:
            err = (proc.stdout + "\n" + proc.stderr).strip()
            return BuildResult(
                success=False,
                target="cs",
                method_name=sig.method_name,
                out_dir=resolved_out,
                error=f"Dafny C# verification/build failed (exit {proc.returncode}):\n{err}",
            )

        dest_dir = resolved_out / f"{sig.python_name}_cs"
        if dest_dir.exists():
            shutil.rmtree(dest_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)

        compiled_cs = dest_dir / "DafnyCompiled.cs"
        compiled_cs.write_text((tmp_path / f"{sig.python_name}.cs").read_text())

        cs_method = _pascal_case(sig.method_name)
        wrapper_path = dest_dir / f"{cs_method}.cs"
        wrapper_path.write_text(
            _render_cs_wrapper(
                sig,
                source_name=dfy_path.name,
                source_sha256=source_sha,
                toolchain=toolchain,
            )
        )

        tfm = _detect_dotnet_tfm()
        csproj_path = dest_dir / f"{cs_method}.csproj"
        csproj_path.write_text(
            f"""<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>{tfm}</TargetFramework>
    <OutputType>Library</OutputType>
    <ImplicitUsings>disable</ImplicitUsings>
    <Nullable>disable</Nullable>
    <NoWarn>CS0162;CS0164;CS0168;CS0219;CS0414;CS0649;CS8600;CS8602;CS8603;CS8604;CS8618;CS8625;CS8767</NoWarn>
  </PropertyGroup>
</Project>
"""
        )

        return BuildResult(
            success=True,
            target="cs",
            method_name=sig.method_name,
            out_dir=resolved_out,
            wrapper_path=wrapper_path,
            artifact_dir=dest_dir,
            artifacts=[wrapper_path, csproj_path, compiled_cs],
        )


# ===========================================================================
# 3. Rust target (`--target rs`, plus C-ABI `.h` header for scalar/tuple FFI)
# ===========================================================================


def _dafny_type_to_rs(dafny_type: str | None, dt_names: set[str], *, param: bool = False) -> str:
    if not dafny_type:
        return "()"
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        return "(" + ", ".join(_dafny_type_to_rs(el, dt_names) for el in tup) + ")"
    if t in ("nat", "int"):
        return "i64"
    if t == "bool":
        return "bool"
    if t == "real":
        return "f64"
    if t == "string":
        return "&str" if param else "String"
    if t.startswith("seq<") and t.endswith(">"):
        inner = _dafny_type_to_rs(t[4:-1], dt_names)
        return f"&[{inner}]" if param else f"Vec<{inner}>"
    if t in dt_names:
        return f"&{t}" if (param and t in dt_names) else t
    return "()"


def _rs_to_dafny_expr(var_expr: str, dafny_type: str, dt_map: dict[str, "DatatypeDef"], *, by_ref: bool = False) -> str:
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        elems = ", ".join(_rs_to_dafny_expr(f"{var_expr}.{i}", el, dt_map) for i, el in enumerate(tup))
        expr = f"({elems})"
        return f"&{expr}" if by_ref else expr
    if t == "nat":
        expr = f"witness_checked_nat({var_expr})"
        return f"&{expr}" if by_ref else expr
    if t == "int":
        expr = f"dafny_runtime::DafnyInt::from({var_expr})"
        return f"&{expr}" if by_ref else expr
    if t == "bool":
        return var_expr
    if t == "string":
        expr = f"dafny_runtime::string_of({var_expr})"
        return f"&{expr}" if by_ref else expr
    if t.startswith("seq<") and t.endswith(">"):
        inner = t[4:-1].strip()
        item_var = "x" if inner in dt_map else "*x"
        if inner == "string":
            item_var = "x.as_str()"
        elif inner.startswith("seq<"):
            item_var = "x.as_slice()"
        expr = f"{var_expr}.iter().map(|x| {_rs_to_dafny_expr(item_var, inner, dt_map)}).collect::<dafny_runtime::Sequence<_>>()"
        return f"&{expr}" if by_ref else expr
    if t in dt_map:
        expr = f"to_dafny_{_snake_case(t)}({var_expr})"
        return f"&{expr}" if by_ref else expr
    return var_expr


def _rs_from_dafny_expr(var_expr: str, dafny_type: str | None, dt_map: dict[str, "DatatypeDef"]) -> str:
    if not dafny_type:
        return "()"
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        elems = ", ".join(_rs_from_dafny_expr(f"{var_expr}.{i}", el, dt_map) for i, el in enumerate(tup))
        return f"({elems})"
    if t in ("nat", "int"):
        return f"witness_checked_i64(&({var_expr}))"
    if t == "bool":
        return var_expr
    if t == "string":
        return f"({var_expr}).to_array().iter().map(|c| c.0).collect::<String>()"
    if t.startswith("seq<") and t.endswith(">"):
        inner = t[4:-1].strip()
        inner_var = "x.clone()" if inner not in ("bool",) else "*x"
        return f"({var_expr}).to_array().iter().map(|x| {_rs_from_dafny_expr(inner_var, inner, dt_map)}).collect::<Vec<_>>()"
    if t in dt_map:
        return f"from_dafny_{_snake_case(t)}(&({var_expr}))"
    return var_expr


def _render_rs_datatypes(datatypes: list["DatatypeDef"]) -> str:
    if not datatypes:
        return ""
    dt_map = {dt.name: dt for dt in datatypes}
    dt_names = set(dt_map)
    blocks: list[str] = []

    for dt in datatypes:
        sn = _snake_case(dt.name)
        if dt.is_enum:
            variants = "\n".join(f"    {v.name}," for v in dt.variants)
            blocks.append(f"#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]\npub enum {dt.name} {{\n{variants}\n}}")

            to_arms = "\n".join(
                f"        {dt.name}::{v.name} => Rc::new(compiled::_module::{dt.name}::{v.name} {{}}),"
                for v in dt.variants
            )
            blocks.append(
                f"fn to_dafny_{sn}(v: &{dt.name}) -> Rc<compiled::_module::{dt.name}> {{\n"
                f"    match v {{\n{to_arms}\n    }}\n}}"
            )
            from_arms = "\n".join(
                f"        compiled::_module::{dt.name}::{v.name} {{}} => {dt.name}::{v.name},"
                for v in dt.variants
            )
            blocks.append(
                f"fn from_dafny_{sn}(v: &Rc<compiled::_module::{dt.name}>) -> {dt.name} {{\n"
                f"    match v.as_ref() {{\n{from_arms}\n    }}\n}}"
            )
        elif dt.is_single_record:
            v = dt.variants[0]
            fields = "\n".join(f"    pub {fn}: {_dafny_type_to_rs(ft, dt_names)}," for fn, ft in v.fields)
            blocks.append(f"#[derive(Debug, Clone, PartialEq, Eq)]\npub struct {dt.name} {{\n{fields}\n}}")

            ctor_fields = []
            for fn, ft in v.fields:
                ref_expr = f"v.{fn}.as_str()" if ft.strip() == "string" else (f"&v.{fn}" if ft.strip() in dt_names else f"v.{fn}")
                ctor_fields.append(f"        {fn}: {_rs_to_dafny_expr(ref_expr, ft, dt_map)},")
            blocks.append(
                f"fn to_dafny_{sn}(v: &{dt.name}) -> Rc<compiled::_module::{dt.name}> {{\n"
                f"    Rc::new(compiled::_module::{dt.name}::{v.name} {{\n" + "\n".join(ctor_fields) + "\n    })\n}"
            )
            pat_fields = ", ".join(fn for fn, _ in v.fields)
            out_fields = "\n".join(
                f"            {fn}: {_rs_from_dafny_expr(f'(*{fn})' if ft.strip() == 'bool' else f'{fn}.clone()', ft, dt_map)},"
                for fn, ft in v.fields
            )
            blocks.append(
                f"fn from_dafny_{sn}(v: &Rc<compiled::_module::{dt.name}>) -> {dt.name} {{\n"
                f"    match v.as_ref() {{\n"
                f"        compiled::_module::{dt.name}::{v.name} {{ {pat_fields} }} => {dt.name} {{\n"
                f"{out_fields}\n        }},\n    }}\n}}"
            )
        else:
            var_lines = []
            for v in dt.variants:
                if v.fields:
                    f_str = ", ".join(f"{fn}: {_dafny_type_to_rs(ft, dt_names)}" for fn, ft in v.fields)
                    var_lines.append(f"    {v.name} {{ {f_str} }},")
                else:
                    var_lines.append(f"    {v.name},")
            blocks.append(
                f"#[derive(Debug, Clone, PartialEq, Eq)]\npub enum {dt.name} {{\n" + "\n".join(var_lines) + "\n}"
            )

            to_arms = []
            for v in dt.variants:
                if v.fields:
                    pat = ", ".join(fn for fn, _ in v.fields)
                    inits = ", ".join(
                        f"{fn}: {_rs_to_dafny_expr(f'{fn}.as_str()' if ft.strip() == 'string' else (fn if ft.strip() in dt_names else f'*{fn}'), ft, dt_map)}"
                        for fn, ft in v.fields
                    )
                    to_arms.append(
                        f"        {dt.name}::{v.name} {{ {pat} }} => Rc::new(compiled::_module::{dt.name}::{v.name} {{ {inits} }}),"
                    )
                else:
                    to_arms.append(f"        {dt.name}::{v.name} => Rc::new(compiled::_module::{dt.name}::{v.name} {{}}),")
            blocks.append(
                f"fn to_dafny_{sn}(v: &{dt.name}) -> Rc<compiled::_module::{dt.name}> {{\n"
                f"    match v {{\n" + "\n".join(to_arms) + "\n    }\n}"
            )

            from_arms = []
            for v in dt.variants:
                if v.fields:
                    pat = ", ".join(fn for fn, _ in v.fields)
                    inits = ", ".join(
                        f"{fn}: {_rs_from_dafny_expr(f'(*{fn})' if ft.strip() == 'bool' else f'{fn}.clone()', ft, dt_map)}"
                        for fn, ft in v.fields
                    )
                    from_arms.append(
                        f"        compiled::_module::{dt.name}::{v.name} {{ {pat} }} => {dt.name}::{v.name} {{ {inits} }},"
                    )
                else:
                    from_arms.append(
                        f"        compiled::_module::{dt.name}::{v.name} {{}} => {dt.name}::{v.name},"
                    )
            blocks.append(
                f"fn from_dafny_{sn}(v: &Rc<compiled::_module::{dt.name}>) -> {dt.name} {{\n"
                f"    match v.as_ref() {{\n" + "\n".join(from_arms) + "\n    }\n}"
            )

    return "\n\n".join(blocks) + "\n\n"


def _is_c_scalar(dafny_type: str | None) -> bool:
    return (dafny_type or "").strip() in ("int", "nat", "bool")


def _dafny_to_c_type(dafny_type: str) -> str:
    return "bool" if dafny_type.strip() == "bool" else "int64_t"


def _render_rs_c_ffi(sig: "ExportedSignature") -> tuple[str, str | None]:
    """If all parameters are C scalars and the return type is a C scalar or
    tuple of C scalars, emit a `#[no_mangle] pub extern "C"` wrapper + C header."""
    if not all(_is_c_scalar(dt) for _, dt in sig.params):
        return "", None
    ret_t = (sig.return_type or "").strip()
    tup = _parse_tuple_types(ret_t) if ret_t else None
    if not (_is_c_scalar(ret_t) or (tup is not None and all(_is_c_scalar(el) for el in tup))):
        return "", None

    c_fn = f"witness_{sig.python_name}"
    rs_params = ", ".join(f"{name}: {'bool' if dt.strip() == 'bool' else 'i64'}" for name, dt in sig.params)
    c_params = ", ".join(f"{_dafny_to_c_type(dt)} {name}" for name, dt in sig.params) or "void"
    call_args = ", ".join(name for name, _ in sig.params)

    if tup is not None:
        struct_name = f"{_pascal_case(sig.method_name)}Result"
        rs_fields = "\n".join(
            f"    pub item_{i}: {'bool' if el.strip() == 'bool' else 'i64'}," for i, el in enumerate(tup)
        )
        c_fields = "\n".join(f"  {_dafny_to_c_type(el)} item_{i};" for i, el in enumerate(tup))
        init_fields = ", ".join(f"item_{i}: res.{i}" for i in range(len(tup)))
        rs_ffi = (
            f"\n#[repr(C)]\n#[derive(Debug, Clone, Copy, PartialEq, Eq)]\n"
            f"pub struct {struct_name} {{\n{rs_fields}\n}}\n\n"
            f"#[no_mangle]\npub extern \"C\" fn {c_fn}({rs_params}) -> {struct_name} {{\n"
            f"    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {{\n"
            f"        let res = {sig.python_name}({call_args});\n"
            f"        {struct_name} {{ {init_fields} }}\n"
            f"    }})) {{\n"
            f"        Ok(val) => val,\n"
            f"        Err(_) => std::process::abort(),\n"
            f"    }}\n}}\n"
        )
        c_header = (
            f"/* C-ABI header for formally verified `{sig.method_name}` (Witness).\n"
            f" * Boundary safety: Dafny int/nat values are narrowed to signed 64-bit int64_t;\n"
            f" * out-of-range outputs or negative inputs to nat parameters trap via abort() rather than wrapping. */\n"
            f"#ifndef WITNESS_{sig.python_name.upper()}_H\n"
            f"#define WITNESS_{sig.python_name.upper()}_H\n\n"
            f"#include <stdbool.h>\n#include <stdint.h>\n\n"
            f"#ifdef __cplusplus\nextern \"C\" {{\n#endif\n\n"
            f"typedef struct {{\n{c_fields}\n}} {struct_name};\n\n"
            f"{struct_name} {c_fn}({c_params});\n\n"
            f"#ifdef __cplusplus\n}}\n#endif\n#endif\n"
        )
        return rs_ffi, c_header

    rs_ret = "bool" if ret_t == "bool" else "i64"
    c_ret = _dafny_to_c_type(ret_t)
    rs_ffi = (
        f"\n#[no_mangle]\npub extern \"C\" fn {c_fn}({rs_params}) -> {rs_ret} {{\n"
        f"    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {sig.python_name}({call_args}))) {{\n"
        f"        Ok(val) => val,\n"
        f"        Err(_) => std::process::abort(),\n"
        f"    }}\n}}\n"
    )
    c_header = (
        f"/* C-ABI header for formally verified `{sig.method_name}` (Witness).\n"
        f" * Boundary safety: Dafny int/nat values are narrowed to signed 64-bit int64_t;\n"
        f" * out-of-range outputs or negative inputs to nat parameters trap via abort() rather than wrapping. */\n"
        f"#ifndef WITNESS_{sig.python_name.upper()}_H\n"
        f"#define WITNESS_{sig.python_name.upper()}_H\n\n"
        f"#include <stdbool.h>\n#include <stdint.h>\n\n"
        f"#ifdef __cplusplus\nextern \"C\" {{\n#endif\n\n"
        f"{c_ret} {c_fn}({c_params});\n\n"
        f"#ifdef __cplusplus\n}}\n#endif\n#endif\n"
    )
    return rs_ffi, c_header


def _render_rs_wrapper(
    sig: "ExportedSignature",
    *,
    source_name: str,
    source_sha256: str,
    toolchain: str,
) -> tuple[str, str | None]:
    dt_map = {dt.name: dt for dt in sig.datatypes}
    dt_names = set(dt_map)
    rs_params = ", ".join(
        f"{_snake_case(name)}: {_dafny_type_to_rs(dtype, dt_names, param=True)}"
        for name, dtype in sig.params
    )
    rs_ret = _dafny_type_to_rs(sig.return_type, dt_names)
    call_args = ", ".join(
        _rs_to_dafny_expr(_snake_case(name), dtype, dt_map, by_ref=True)
        for name, dtype in sig.params
    )
    dt_block = _render_rs_datatypes(sig.datatypes)
    rc_import = "use std::rc::Rc;\n" if sig.datatypes else ""

    if sig.return_type:
        ret_conv = _rs_from_dafny_expr("raw", sig.return_type, dt_map)
        body = (
            f"    let raw = compiled::_module::_default::{sig.method_name}({call_args});\n"
            f"    {ret_conv}"
        )
    else:
        body = f"    compiled::_module::_default::{sig.method_name}({call_args});"

    ffi_block, c_header = _render_rs_c_ffi(sig)

    combined_rs = dt_block + "\n" + body
    rs_boundary_helpers: list[str] = []
    if "witness_checked_i64(" in combined_rs:
        rs_boundary_helpers.append(
            "#[allow(dead_code)]\n"
            "fn witness_checked_i64(v: &dafny_runtime::DafnyInt) -> i64 {\n"
            "    let min = dafny_runtime::DafnyInt::from(i64::MIN);\n"
            "    let max = dafny_runtime::DafnyInt::from(i64::MAX);\n"
            "    if v < &min || v > &max {\n"
            '        panic!("witness: Dafny integer {:?} overflows i64 boundary", v);\n'
            "    }\n"
            "    i64::from(v.clone())\n"
            "}"
        )
    if "witness_checked_nat(" in combined_rs:
        rs_boundary_helpers.append(
            "#[allow(dead_code)]\n"
            "fn witness_checked_nat(v: i64) -> dafny_runtime::DafnyInt {\n"
            "    if v < 0 {\n"
            '        panic!("witness: negative value {} violates Dafny nat boundary", v);\n'
            "    }\n"
            "    dafny_runtime::DafnyInt::from(v)\n"
            "}"
        )
    rs_boundary_block = ("\n\n".join(rs_boundary_helpers) + "\n\n") if rs_boundary_helpers else ""

    lib_rs = f"""//! Formally verified against its Dafny contract (`{sig.python_name}`) exported by Witness.
//! Source:    {source_name} (sha256:{source_sha256[:16]})
//! Toolchain: {toolchain}

#[allow(warnings, nonstandard_style)]
mod compiled;
{rc_import}
{rs_boundary_block}{dt_block}/// Execute the formally verified Dafny `{sig.method_name}` implementation.
pub fn {sig.python_name}({rs_params}) -> {rs_ret} {{
{body}
}}
{ffi_block}"""
    return lib_rs, c_header


def build_rs_verified(
    dfy_path: Path,
    sig: "ExportedSignature",
    *,
    resolved_out: Path,
    binary: Path | str,
    source_sha: str,
    toolchain: str,
) -> "BuildResult":
    from witness.build import BuildResult

    with tempfile.TemporaryDirectory(prefix="witness_build_rs_") as tmp:
        tmp_path = Path(tmp)
        tmp_out = tmp_path / sig.python_name
        cmd = [
            str(binary),
            "translate",
            "rs",
            "--enforce-determinism",
            "--include-runtime",
            str(dfy_path),
            "--output",
            str(tmp_out),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=default_dafny_timeout())
        if proc.returncode != 0:
            err = (proc.stdout + "\n" + proc.stderr).strip()
            return BuildResult(
                success=False,
                target="rs",
                method_name=sig.method_name,
                out_dir=resolved_out,
                error=f"Dafny Rust verification/build failed (exit {proc.returncode}):\n{err}",
            )

        gen_root = tmp_path / f"{sig.python_name}-rust"
        dest_dir = resolved_out / f"{sig.python_name}_rs"
        if dest_dir.exists():
            shutil.rmtree(dest_dir)
        dest_dir.mkdir(parents=True, exist_ok=True)

        # Share one `dafny_runtime` path crate across all exported Rust crates in
        # `resolved_out` so downstream Cargo workspaces can depend on multiple
        # verified crates simultaneously without a Cargo lockfile collision.
        shared_runtime = resolved_out / "_dafny_rust_runtime"
        if not (shared_runtime / "Cargo.toml").exists():
            if shared_runtime.exists():
                shutil.rmtree(shared_runtime)
            shutil.copytree(gen_root / "runtime", shared_runtime)

        src_dir = dest_dir / "src"
        src_dir.mkdir(parents=True, exist_ok=True)

        raw_rs = (gen_root / "src" / f"{sig.python_name}.rs").read_text()
        # Rewrite crate::_module references so `compiled` can live cleanly as `mod compiled;`.
        raw_rs = raw_rs.replace("crate::_module::", "crate::compiled::_module::")
        # Strip inner crate-level attributes (#![...]) because `compiled` is a submodule, not crate root.
        raw_rs = re.sub(r"^#!\[[^\]]*\]\s*\n", "", raw_rs, flags=re.MULTILINE)
        compiled_rs = src_dir / "compiled.rs"
        compiled_rs.write_text(raw_rs)

        lib_rs_text, c_header_text = _render_rs_wrapper(
            sig,
            source_name=dfy_path.name,
            source_sha256=source_sha,
            toolchain=toolchain,
        )
        wrapper_path = src_dir / "lib.rs"
        wrapper_path.write_text(lib_rs_text)

        header_path: Path | None = None
        artifacts: list[Path] = [wrapper_path, compiled_rs]
        if c_header_text is not None:
            header_path = dest_dir / f"{sig.python_name}.h"
            header_path.write_text(c_header_text)
            artifacts.append(header_path)

        cargo_toml = dest_dir / "Cargo.toml"
        crate_types = '["rlib", "cdylib"]' if header_path is not None else '["rlib"]'
        cargo_toml.write_text(
            f"""[package]
name = "witness_{sig.python_name}"
version = "0.1.0"
edition = "2021"

[lib]
crate-type = {crate_types}

[dependencies]
dafny_runtime = {{ path = "../_dafny_rust_runtime" }}
"""
        )
        artifacts.append(cargo_toml)

        return BuildResult(
            success=True,
            target="rs",
            method_name=sig.method_name,
            out_dir=resolved_out,
            wrapper_path=wrapper_path,
            types_path=header_path,
            artifact_dir=dest_dir,
            artifacts=artifacts,
        )


# ===========================================================================
# 4. Java 17+ target (`--target java`)
# ===========================================================================


def _dafny_type_to_java(
    dafny_type: str | None,
    dt_names: set[str],
    *,
    boxed: bool = False,
    tuple_record_name: str | None = None,
) -> str:
    if not dafny_type:
        return "void"
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        if tuple_record_name:
            return tuple_record_name
        return "java.util.List<Object>"
    if t in ("nat", "int"):
        return "Long" if boxed else "long"
    if t == "bool":
        return "Boolean" if boxed else "boolean"
    if t == "real":
        return "Double" if boxed else "double"
    if t == "string":
        return "String"
    if t.startswith("seq<") and t.endswith(">"):
        inner = _dafny_type_to_java(t[4:-1], dt_names, boxed=True)
        return f"java.util.List<{inner}>"
    if t in dt_names:
        return t
    return "Object"


def _java_dafny_type(dafny_type: str, dt_names: set[str], internal_pkg: str) -> str:
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        inner = ", ".join(_java_dafny_type(el, dt_names, internal_pkg) for el in tup)
        return f"dafny.Tuple{len(tup)}<{inner}>"
    if t in ("nat", "int"):
        return "java.math.BigInteger"
    if t == "bool":
        return "java.lang.Boolean"
    if t == "string":
        return "dafny.DafnySequence<? extends dafny.CodePoint>"
    if t.startswith("seq<") and t.endswith(">"):
        return f"dafny.DafnySequence<? extends {_java_dafny_type(t[4:-1], dt_names, internal_pkg)}>"
    if t in dt_names:
        return f"{internal_pkg}.{t}"
    return "java.lang.Object"


def _java_type_descriptor(dafny_type: str, dt_names: set[str], internal_pkg: str) -> str:
    t = dafny_type.strip()
    tup = _parse_tuple_types(t)
    if tup is not None:
        inner = ", ".join(_java_type_descriptor(el, dt_names, internal_pkg) for el in tup)
        return f"dafny.Tuple{len(tup)}._typeDescriptor({inner})"
    if t in ("nat", "int"):
        return "dafny.TypeDescriptor.BIG_INTEGER"
    if t == "bool":
        return "dafny.TypeDescriptor.BOOLEAN"
    if t == "string":
        return "dafny.DafnySequence._typeDescriptor(dafny.TypeDescriptor.UNICODE_CHAR)"
    if t.startswith("seq<") and t.endswith(">"):
        return f"dafny.DafnySequence._typeDescriptor({_java_type_descriptor(t[4:-1], dt_names, internal_pkg)})"
    if t in dt_names:
        return f"{internal_pkg}.{t}._typeDescriptor()"
    return "dafny.TypeDescriptor.OBJECT"


def _java_to_dafny_expr(var_expr: str, dafny_type: str, dt_map: dict[str, "DatatypeDef"], internal_pkg: str) -> str:
    t = dafny_type.strip()
    dt_names = set(dt_map)
    tup = _parse_tuple_types(t)
    if tup is not None:
        args = ", ".join(_java_to_dafny_expr(f"{var_expr}.item{i}()", el, dt_map, internal_pkg) for i, el in enumerate(tup))
        targs = ", ".join(_java_dafny_type(el, dt_names, internal_pkg) for el in tup)
        return f"dafny.Tuple{len(tup)}.<{targs}>create({args})"
    if t == "nat":
        return f"witnessCheckedNat({var_expr})"
    if t == "int":
        return f"java.math.BigInteger.valueOf({var_expr})"
    if t == "bool":
        return var_expr
    if t == "string":
        return f"dafny.DafnySequence.asUnicodeString({var_expr})"
    if t.startswith("seq<") and t.endswith(">"):
        inner = t[4:-1].strip()
        td = _java_type_descriptor(inner, dt_names, internal_pkg)
        j_inner = _java_dafny_type(inner, dt_names, internal_pkg)
        elem = _java_to_dafny_expr("x", inner, dt_map, internal_pkg)
        return f"dafny.DafnySequence.<{j_inner}>fromList({td}, ({var_expr}).stream().<{j_inner}>map(x -> {elem}).toList())"
    if t in dt_map:
        return f"toDafny_{t}({var_expr})"
    return var_expr


def _java_from_dafny_expr(
    var_expr: str,
    dafny_type: str | None,
    dt_map: dict[str, "DatatypeDef"],
    internal_pkg: str,
    *,
    tuple_record_name: str | None = None,
    cast_from_object: bool = False,
) -> str:
    if not dafny_type:
        return ""
    t = dafny_type.strip()
    dt_names = set(dt_map)
    tup = _parse_tuple_types(t)
    if tup is not None:
        args = ", ".join(
            _java_from_dafny_expr(f"({var_expr}).dtor__{i}()", el, dt_map, internal_pkg, cast_from_object=True)
            for i, el in enumerate(tup)
        )
        return f"new {tuple_record_name}({args})" if tuple_record_name else f"java.util.List.of({args})"

    expr = f"(({_java_dafny_type(t, dt_names, internal_pkg)}) ({var_expr}))" if cast_from_object else var_expr
    if t in ("nat", "int"):
        return f"({expr}).longValueExact()"
    if t == "bool":
        return f"({expr}).booleanValue()" if cast_from_object else var_expr
    if t == "string":
        return f"({expr}).verbatimString()"
    if t.startswith("seq<") and t.endswith(">"):
        inner = t[4:-1].strip()
        elem = _java_from_dafny_expr(f"({expr}).select(i)", inner, dt_map, internal_pkg)
        return f"java.util.stream.IntStream.range(0, ({expr}).length()).mapToObj(i -> {elem}).toList()"
    if t in dt_map:
        return f"fromDafny_{t}({expr})"
    return expr


def _render_java_datatypes(datatypes: list["DatatypeDef"], internal_pkg: str) -> tuple[str, str]:
    if not datatypes:
        return "", ""
    dt_map = {dt.name: dt for dt in datatypes}
    dt_names = set(dt_map)
    type_blocks: list[str] = []
    helper_blocks: list[str] = []

    for dt in datatypes:
        fq_dt = f"{internal_pkg}.{dt.name}"
        if dt.is_enum:
            vals = ", ".join(v.name for v in dt.variants)
            type_blocks.append(f"  public enum {dt.name} {{ {vals} }}")

            to_cases = "\n".join(
                f"      case {v.name} -> {fq_dt}.create_{v.name}();" for v in dt.variants
            )
            helper_blocks.append(
                f"  private static {fq_dt} toDafny_{dt.name}({dt.name} value) {{\n"
                f"    return switch (value) {{\n{to_cases}\n    }};\n"
                f"  }}"
            )
            from_lines = [f"  private static {dt.name} fromDafny_{dt.name}({fq_dt} value) {{"]
            for v in dt.variants:
                from_lines.append(f"    if (value.is_{v.name}()) return {dt.name}.{v.name};")
            from_lines.append(f'    throw new IllegalStateException("Unexpected Dafny {dt.name}: " + value);')
            from_lines.append("  }")
            helper_blocks.append("\n".join(from_lines))

        elif dt.is_single_record:
            v = dt.variants[0]
            fields_sig = ", ".join(
                f"{_dafny_type_to_java(ft, dt_names)} {_java_ident(_camel_case(fn))}" for fn, ft in v.fields
            )
            type_blocks.append(f"  public record {dt.name}({fields_sig}) {{}}")

            ctor_args = ", ".join(
                _java_to_dafny_expr(f"value.{_java_ident(_camel_case(fn))}()", ft, dt_map, internal_pkg)
                for fn, ft in v.fields
            )
            helper_blocks.append(
                f"  private static {fq_dt} toDafny_{dt.name}({dt.name} value) {{\n"
                f"    return {fq_dt}.create_{v.name}({ctor_args});\n"
                f"  }}"
            )
            out_args = ", ".join(
                _java_from_dafny_expr(f"value.dtor_{fn}()", ft, dt_map, internal_pkg) for fn, ft in v.fields
            )
            helper_blocks.append(
                f"  private static {dt.name} fromDafny_{dt.name}({fq_dt} value) {{\n"
                f"    return new {dt.name}({out_args});\n"
                f"  }}"
            )
        else:
            permits = ", ".join(f"{dt.name}.{v.name}" for v in dt.variants)
            iface_lines = [f"  public sealed interface {dt.name} permits {permits} {{"]
            for v in dt.variants:
                fields_sig = ", ".join(
                    f"{_dafny_type_to_java(ft, dt_names)} {_java_ident(_camel_case(fn))}" for fn, ft in v.fields
                )
                iface_lines.append(f"    record {v.name}({fields_sig}) implements {dt.name} {{}}")
            iface_lines.append("  }")
            type_blocks.append("\n".join(iface_lines))

            to_lines = [f"  private static {fq_dt} toDafny_{dt.name}({dt.name} value) {{"]
            for v in dt.variants:
                args = ", ".join(
                    _java_to_dafny_expr(f"x.{_java_ident(_camel_case(fn))}()", ft, dt_map, internal_pkg)
                    for fn, ft in v.fields
                )
                to_lines.append(f"    if (value instanceof {dt.name}.{v.name} x) return {fq_dt}.create_{v.name}({args});")
            to_lines.append(f'    throw new IllegalArgumentException("Unexpected {dt.name}: " + value);')
            to_lines.append("  }")
            helper_blocks.append("\n".join(to_lines))

            from_lines = [f"  private static {dt.name} fromDafny_{dt.name}({fq_dt} value) {{"]
            for v in dt.variants:
                out_args = ", ".join(
                    _java_from_dafny_expr(f"value.dtor_{fn}()", ft, dt_map, internal_pkg) for fn, ft in v.fields
                )
                from_lines.append(f"    if (value.is_{v.name}()) return new {dt.name}.{v.name}({out_args});")
            from_lines.append(f'    throw new IllegalStateException("Unexpected Dafny {dt.name}: " + value);')
            from_lines.append("  }")
            helper_blocks.append("\n".join(from_lines))

    return "\n\n".join(type_blocks) + "\n\n", "\n\n".join(helper_blocks) + "\n\n"


def _render_java_wrapper(
    sig: "ExportedSignature",
    *,
    internal_pkg: str,
    source_name: str,
    source_sha256: str,
    toolchain: str,
) -> str:
    dt_map = {dt.name: dt for dt in sig.datatypes}
    dt_names = set(dt_map)
    class_name = _pascal_case(sig.method_name)
    java_method = _camel_case(sig.method_name)

    ret_tup = _parse_tuple_types(sig.return_type) if sig.return_type else None
    tuple_record_name = f"{class_name}Result" if ret_tup is not None else None
    tuple_record_block = ""
    if ret_tup is not None and tuple_record_name is not None:
        if len(sig.return_fields) == len(ret_tup):
            field_names = [_java_ident(_camel_case(fn)) for fn, _ in sig.return_fields]
        else:
            field_names = [f"item{i}" for i in range(len(ret_tup))]
        t_fields = ", ".join(
            f"{_dafny_type_to_java(el, dt_names)} {fname}" for el, fname in zip(ret_tup, field_names)
        )
        tuple_record_block = f"  public record {tuple_record_name}({t_fields}) {{}}\n\n"

    java_params = ", ".join(
        f"{_dafny_type_to_java(dtype, dt_names)} {_java_ident(_camel_case(name))}"
        for name, dtype in sig.params
    )
    java_ret = _dafny_type_to_java(sig.return_type, dt_names, tuple_record_name=tuple_record_name)
    call_args = ", ".join(
        _java_to_dafny_expr(_java_ident(_camel_case(name)), dtype, dt_map, internal_pkg)
        for name, dtype in sig.params
    )
    type_block, helper_block = _render_java_datatypes(sig.datatypes, internal_pkg)

    if sig.return_type:
        raw_type = _java_dafny_type(sig.return_type, dt_names, internal_pkg)
        conv = _java_from_dafny_expr(
            "raw",
            sig.return_type,
            dt_map,
            internal_pkg,
            tuple_record_name=tuple_record_name,
        )
        # Note: Dafny emits raw `dafny.TupleN` for multi-return methods and typed
        # `dafny.TupleN<...>` for explicit tuple returns; `@SuppressWarnings("unchecked")`
        # lets both call sites assign cleanly to `raw_type`.
        body = (
            f"    {raw_type} raw = {internal_pkg}.__default.{sig.method_name}({call_args});\n"
            f"    return {conv};"
        )
    else:
        body = f"    {internal_pkg}.__default.{sig.method_name}({call_args});"

    java_boundary_block = ""
    if "witnessCheckedNat(" in (helper_block + "\n" + body):
        java_boundary_block = (
            "  private static java.math.BigInteger witnessCheckedNat(long value) {\n"
            "    if (value < 0L) {\n"
            '      throw new IllegalArgumentException("witness: negative value " + value + " violates Dafny nat boundary");\n'
            "    }\n"
            "    return java.math.BigInteger.valueOf(value);\n"
            "  }\n\n"
        )

    return f"""// Formally verified against its Dafny contract (`{class_name}`) exported by Witness.
// Source:    {source_name} (sha256:{source_sha256[:16]})
// Toolchain: {toolchain}

package witness.verified;

@SuppressWarnings({{"unchecked", "deprecation"}})
public final class {class_name} {{
  private {class_name}() {{}}

{type_block}{tuple_record_block}{java_boundary_block}{helper_block}  /** Execute the formally verified Dafny `{sig.method_name}` implementation. */
  public static {java_ret} {java_method}({java_params}) {{
{body}
  }}
}}
"""


def build_java_verified(
    dfy_path: Path,
    sig: "ExportedSignature",
    *,
    resolved_out: Path,
    binary: Path | str,
    source_sha: str,
    toolchain: str,
) -> "BuildResult":
    from witness.build import BuildResult

    internal_pkg = f"witness.verified.internal.{sig.python_name}"
    class_name = _pascal_case(sig.method_name)

    with tempfile.TemporaryDirectory(prefix="witness_build_java_") as tmp:
        tmp_path = Path(tmp)
        tmp_out = tmp_path / sig.python_name
        cmd = [
            str(binary),
            "translate",
            "java",
            "--enforce-determinism",
            "--include-runtime",
            str(dfy_path),
            "--output",
            str(tmp_out),
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=default_dafny_timeout())
        if proc.returncode != 0:
            err = (proc.stdout + "\n" + proc.stderr).strip()
            return BuildResult(
                success=False,
                target="java",
                method_name=sig.method_name,
                out_dir=resolved_out,
                error=f"Dafny Java verification/build failed (exit {proc.returncode}):\n{err}",
            )

        gen_root = tmp_path / f"{sig.python_name}-java"
        dest_dir = resolved_out / f"{sig.python_name}_java"
        if dest_dir.exists():
            shutil.rmtree(dest_dir)

        java_src_root = dest_dir / "src" / "main" / "java"
        dafny_dest = java_src_root / "dafny"
        internal_dest = java_src_root / "witness" / "verified" / "internal" / sig.python_name
        dafny_dest.mkdir(parents=True, exist_ok=True)
        internal_dest.mkdir(parents=True, exist_ok=True)

        # Bundle generated `dafny/` runtime verbatim.
        for item in (gen_root / "dafny").iterdir():
            if item.is_file() and item.suffix == ".java":
                shutil.copy2(item, dafny_dest / item.name)

        # Relocate `_System` into `witness.verified.internal.<snake>` so multiple
        # verified Java libraries can share one JVM classpath without colliding on `_System.__default`.
        sys_dir = gen_root / "_System"
        if sys_dir.exists():
            for item in sys_dir.iterdir():
                if item.is_file() and item.suffix == ".java":
                    content = item.read_text()
                    content = re.sub(r"^\s*package\s+_System;", f"package {internal_pkg};", content, flags=re.MULTILINE)
                    content = content.replace("_System.", f"{internal_pkg}.")
                    (internal_dest / item.name).write_text(content)

        wrapper_path = java_src_root / "witness" / "verified" / f"{class_name}.java"
        wrapper_path.parent.mkdir(parents=True, exist_ok=True)
        wrapper_path.write_text(
            _render_java_wrapper(
                sig,
                internal_pkg=internal_pkg,
                source_name=dfy_path.name,
                source_sha256=source_sha,
                toolchain=toolchain,
            )
        )

        pom_path = dest_dir / "pom.xml"
        pom_path.write_text(
            f"""<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0"
         xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
         xsi:schemaLocation="http://maven.apache.org/POM/4.0.0 https://maven.apache.org/xsd/maven-4.0.0.xsd">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.obsvra.witness</groupId>
  <artifactId>witness-{sig.python_name.replace("_", "-")}</artifactId>
  <version>0.1.0</version>
  <packaging>jar</packaging>
  <properties>
    <maven.compiler.release>17</maven.compiler.release>
    <project.build.sourceEncoding>UTF-8</project.build.sourceEncoding>
  </properties>
</project>
"""
        )

        return BuildResult(
            success=True,
            target="java",
            method_name=sig.method_name,
            out_dir=resolved_out,
            wrapper_path=wrapper_path,
            types_path=pom_path,
            artifact_dir=dest_dir,
            artifacts=[wrapper_path, pom_path, java_src_root],
        )
