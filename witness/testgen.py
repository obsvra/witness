"""Downstream boundary test suite export via `dafny generate-tests` (Unit 7 / HANDOFF Stage 4).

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

from witness.dafny_runner import DEFAULT_DAFNY_PATH, run_dafny
from witness.lock import LockedSpec, draft_spec_from_locked, load_locked_spec

SUPPORTED_TESTGEN_MODES = ("Block", "InlinedBlock", "Path")

_METHOD_DECL_RE = re.compile(r"\bmethod\s+(?:\{[^}]*\}\s*)*(?P<name>[A-Za-z_][A-Za-z0-9_']*)\s*\(")
_MODULE_DECL_RE = re.compile(r"^\s*module\s+[A-Za-z_][A-Za-z0-9_']*\s*\{", re.MULTILINE)
_TEST_METHOD_RE = re.compile(r"\bmethod\s+\{:test\}\s+[A-Za-z_][A-Za-z0-9_']*\s*\(")


@dataclass(frozen=True)
class TestGenResult:
    __test__ = False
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


def render_confirmed_example_tests(
    locked: LockedSpec,
    mod_name: str,
    *,
    pinned_only: bool = True,
) -> tuple[str, int]:
    """Render Dafny `{:test}` methods asserting confirmed (or pinned) interview examples."""
    spec = draft_spec_from_locked(locked)
    if spec is None:
        return "", 0
    methods: list[str] = []
    idx = 0
    for conf in locked.confirmations or []:
        if not conf.get("accepted") or not conf.get("output"):
            continue
        if pinned_only and not conf.get("pinned"):
            continue
        inputs = conf.get("inputs") or {}
        if not isinstance(inputs, dict):
            continue
        if any(p["name"] not in inputs for p in spec.parameters):
            continue
        idx += 1
        args = ", ".join(str(inputs[p["name"]]) for p in spec.parameters)
        expected = str(conf["output"]).strip()
        methods.append(
            "\n".join(
                [
                    f"  method {{:test}} WitnessPinnedExample_{idx}() {{",
                    f"    var actual := {mod_name}.{spec.method_name}({args});",
                    f"    expect actual == {expected};",
                    "  }",
                ]
            )
        )
    if not methods:
        return "", 0
    return "\n\n".join(methods), len(methods)


def generate_boundary_tests(
    dfy_path: Path,
    method_name: str | None = None,
    *,
    mode: str = "Block",
    out_path: Path | None = None,
    dafny_bin: Path | str | None = None,
    loop_unroll: int = -1,
    length_limit: int = 0,
    spec_path: Path | None = None,
) -> TestGenResult:
    """Invoke `dafny generate-tests` on `dfy_path` and return/save the boundary test suite."""
    if mode not in SUPPORTED_TESTGEN_MODES:
        raise ValueError(f"Unsupported testgen mode {mode!r}; expected one of {', '.join(SUPPORTED_TESTGEN_MODES)}")

    dfy_path = Path(dfy_path)
    source = dfy_path.read_text()
    target_method = method_name or infer_primary_method_name(source)
    wrapped_source, mod_name = wrap_for_test_generation(source, target_method)

    with tempfile.TemporaryDirectory(prefix="witness_testgen_") as tmp:
        wrapped_path = Path(tmp) / f"{dfy_path.stem}.dfy"
        wrapped_path.write_text(wrapped_source)
        args = [mode, "--use-basename-for-filename"]
        if loop_unroll >= 0:
            args.extend(["--loop-unroll", str(loop_unroll)])
        if length_limit > 0:
            args.extend(["--length-limit", str(length_limit)])
        args.append(str(wrapped_path))

        proc = run_dafny("generate-tests", args, dafny_bin=dafny_bin)

    if proc.returncode != 0 or proc.timed_out:
        err = proc.combined.strip()
        return TestGenResult(
            success=False,
            mode=mode,
            method_name=target_method,
            test_count=0,
            error=err,
        )

    cleaned_tests = _normalize_generated_tests(proc.stdout, mod_name, dfy_path.stem)

    # Inject pinned confirmed-example `{:test}` methods from the locked spec if present.
    effective_spec: Path | None = Path(spec_path) if spec_path is not None else None
    if effective_spec is None and dfy_path.parent.name == "src":
        cand_lock = dfy_path.parent.parent / "specs" / f"{target_method}.locked.json"
        if cand_lock.exists():
            effective_spec = cand_lock
    if effective_spec is not None and effective_spec.exists():
        pinned_block, pinned_count = render_confirmed_example_tests(
            load_locked_spec(effective_spec), mod_name, pinned_only=True
        )
        if pinned_count > 0:
            close_idx = cleaned_tests.rfind("}")
            if close_idx != -1:
                cleaned_tests = (
                    cleaned_tests[:close_idx].rstrip()
                    + "\n\n"
                    + pinned_block
                    + "\n}\n"
                )
            else:
                cleaned_tests = (
                    cleaned_tests.rstrip()
                    + f"\n\nmodule {mod_name}UnitTests {{\n{pinned_block}\n}}\n"
                )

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
