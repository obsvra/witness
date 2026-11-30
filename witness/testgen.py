"""Downstream boundary test suite export via `dafny generate-tests`.

Empirically verified against Dafny 4.11.0:
  `dafny generate-tests <Block|InlinedBlock|Path> <file.dfy>` requires:
    1. The target code to be wrapped inside a `module <Name> { ... }`, and
    2. At least one method/function annotated with `{:testEntry}`.

`wrap_for_test_generation()` applies both transforms cleanly on a temporary
copy (never mutating the user's original `.dfy`), invokes `dafny generate-tests`,
normalizes the generated `include` directive and module name, counts the
synthesized `{:test}` methods, and optionally writes `<stem>_tests.dfy`.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from witness.sanity_gate import DEFAULT_DAFNY_PATH

SUPPORTED_TESTGEN_MODES = ("Block", "InlinedBlock", "Path")

_METHOD_DECL_RE = re.compile(r"\bmethod\s+(?:\{[^}]*\}\s*)*(?P<name>[A-Za-z_][A-Za-z0-9_']*)\s*\(")
_MODULE_DECL_RE = re.compile(r"^\s*module\s+[A-Za-z_][A-Za-z0-9_']*\s*\{", re.MULTILINE)
_TEST_METHOD_RE = re.compile(r"\bmethod\s+\{:test\}\s+[A-Za-z_][A-Za-z0-9_']*\s*\(")


@dataclass(frozen=True)
class TestGenResult:
    success: bool
    mode: str
    method_name: str
    test_count: int
    test_source: str = ""
    out_path: Path | None = None
    error: str | None = None


def infer_primary_method_name(dfy_source: str) -> str:
    """Return the last non-lemma `method` name in `dfy_source` (typically the main contract)."""
    matches = list(_METHOD_DECL_RE.finditer(dfy_source))
    if not matches:
        raise ValueError("Could not find any `method` declaration in Dafny source")
    # Prefer a method that is not an internal Witness checker if multiple exist.
    for m in reversed(matches):
        name = m.group("name")
        if not name.startswith(("Check", "WitnessCheck_")):
            return name
    return matches[-1].group("name")


def wrap_for_test_generation(
    dfy_source: str,
    method_name: str,
    *,
    module_name: str | None = None,
) -> tuple[str, str]:
    """Annotate `method_name` with `{:testEntry}` and wrap in a `module` if needed.

    Returns `(wrapped_source, effective_module_name)`.
    """
    mod_name = module_name or f"{method_name}Module"
    pattern = re.compile(rf"\bmethod\s+(?P<attrs>(?:\{{[^}}]*\}}\s*)*){re.escape(method_name)}\s*\(")
    match = pattern.search(dfy_source)
    if not match:
        raise ValueError(f"Method {method_name!r} not found in Dafny source")

    attrs = match.group("attrs")
    if "{:testEntry}" not in attrs:
        annotated = (
            dfy_source[: match.start()]
            + f"method {attrs}{{:testEntry}} {method_name}("
            + dfy_source[match.end() :]
        )
    else:
        annotated = dfy_source

    if _MODULE_DECL_RE.search(annotated):
        existing_mod = re.search(r"^\s*module\s+([A-Za-z_][A-Za-z0-9_']*)\s*\{", annotated, re.MULTILINE)
        return annotated, existing_mod.group(1) if existing_mod else mod_name

    indented = "\n".join(("  " + line if line.strip() else "") for line in annotated.splitlines())
    wrapped = f"module {mod_name} {{\n{indented}\n}}\n"
    return wrapped, mod_name


def _normalize_generated_tests(raw_stdout: str, target_module: str, source_stem: str) -> str:
    """Strip temp-path `include` lines and give the generated test module a clean name."""
    lines: list[str] = []
    for line in raw_stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith('include "'):
            continue
        if stripped.startswith("module ") and stripped.endswith("UnitTests {"):
            lines.append(f"module {target_module}UnitTests {{")
            continue
        lines.append(line)
    return "\n".join(lines).strip() + "\n"


def generate_boundary_tests(
    dfy_path: Path,
    method_name: str | None = None,
    *,
    mode: str = "Block",
    out_path: Path | None = None,
    dafny_bin: Path | str | None = None,
    loop_unroll: int = -1,
    length_limit: int = 0,
) -> TestGenResult:
    """Invoke `dafny generate-tests` on `dfy_path` and return/save the boundary test suite."""
    if mode not in SUPPORTED_TESTGEN_MODES:
        raise ValueError(f"Unsupported testgen mode {mode!r}; expected one of {', '.join(SUPPORTED_TESTGEN_MODES)}")

    dfy_path = Path(dfy_path)
    source = dfy_path.read_text()
    target_method = method_name or infer_primary_method_name(source)
    wrapped_source, mod_name = wrap_for_test_generation(source, target_method)

    binary = dafny_bin or os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH
    with tempfile.TemporaryDirectory(prefix="witness_testgen_") as tmp:
        wrapped_path = Path(tmp) / f"{dfy_path.stem}.dfy"
        wrapped_path.write_text(wrapped_source)
        cmd = [str(binary), "generate-tests", mode, "--use-basename-for-filename"]
        if loop_unroll >= 0:
            cmd.extend(["--loop-unroll", str(loop_unroll)])
        if length_limit > 0:
            cmd.extend(["--length-limit", str(length_limit)])
        cmd.append(str(wrapped_path))

        proc = subprocess.run(cmd, capture_output=True, text=True)

    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout).strip()
        return TestGenResult(
            success=False,
            mode=mode,
            method_name=target_method,
            test_count=0,
            error=err,
        )

    cleaned_tests = _normalize_generated_tests(proc.stdout, mod_name, dfy_path.stem)
    # Prepend the wrapped target module so the exported test file is completely
    # self-contained and verifiable/runnable on its own.
    standalone_suite = wrapped_source.rstrip() + "\n\n" + cleaned_tests
    test_count = len(_TEST_METHOD_RE.findall(cleaned_tests))

    written_path: Path | None = None
    if out_path is not None:
        out_path = Path(out_path)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(standalone_suite)
        written_path = out_path

    return TestGenResult(
        success=True,
        mode=mode,
        method_name=target_method,
        test_count=test_count,
        test_source=standalone_suite,
        out_path=written_path,
    )
