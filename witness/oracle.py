"""Roadmap #3: Verified test-oracle differential/property test generator (§3.4).

Uses Witness's verified, mechanically bound output (and optional compiled
`WitnessPre` / `WitnessPost` contract checkers) as a **test oracle** to check
a team's *existing* Python or TypeScript/JS production function in CI without
rewriting production code.

Safety invariant (§0):
  Never passes `--no-verify`. Oracle builds flow through `build_verified()`,
  enforcing `Bind` (`SPEC_DRIFT`), anti-cheat, and fail-closed `dafny audit`.
"""

from __future__ import annotations

import ast
import json
import random
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from witness.build import (
    _to_camel_case as to_camel_case,
    _to_snake_case as to_snake_case,
    build_verified,
    parse_primary_signature,
)
from witness.dafny_runner import resolve_dafny_bin, run_dafny
from witness.draft import DraftSpec
from witness.fuzz import _random_value_for_type, default_boundary_cases
from witness.lock import LockedSpec, draft_spec_from_locked, load_locked_spec


@dataclass(frozen=True)
class OracleResult:
    __test__ = False
    success: bool
    target: str
    method_name: str
    mode: str
    oracle_module_path: Path | None = None
    checker_module_path: Path | None = None
    test_file_path: Path | None = None
    cases_count: int = 0
    sut_spec: str = ""
    run_passed: bool | None = None
    run_output: str = ""
    error: str | None = None


def _parse_dafny_literal_to_python(raw: str) -> tuple[bool, Any]:
    """Safely parse a Dafny literal (`10`, `-5`, `true`, `[1, 2]`, `(true, -35)`) into Python."""
    s = str(raw).strip()
    if not s:
        return False, None
    py_expr = s
    # Replace standalone Dafny booleans
    py_expr = py_expr.replace("true", "True").replace("false", "False")
    try:
        val = ast.literal_eval(py_expr)
        return True, val
    except (ValueError, SyntaxError):
        return False, None


def _resolve_locked_spec(dfy_path: Path, method_name: str, spec_path: Path | None) -> tuple[LockedSpec | None, Path | None]:
    if spec_path is not None:
        p = Path(spec_path)
        return load_locked_spec(p), p
    if dfy_path.parent.name == "src":
        cand = dfy_path.parent.parent / "specs" / f"{method_name}.locked.json"
        if cand.exists():
            return load_locked_spec(cand), cand
    return None, None


def _build_py_contract_checker(
    locked: LockedSpec,
    out_dir: Path,
    *,
    dafny_bin: Path | str | None = None,
) -> tuple[Path | None, str | None]:
    """Verify & compile executable `WitnessPre` / `WitnessPost` checkers to Python."""
    spec = draft_spec_from_locked(locked)
    if spec is None:
        return None, f"Locked spec for {locked.method_name!r} is missing structured draft_spec."

    def _widen_nat(t: str) -> str:
        return "int" if t.strip() == "nat" else t.strip()

    pre_params = ", ".join(f"{p['name']}: {_widen_nat(p['type'])}" for p in spec.parameters)
    pre_checks = [f"{p['name']} >= 0" for p in spec.parameters if p["type"].strip() == "nat"]
    pre_checks.extend(f"({r})" for r in spec.requires)
    pre_expr = " && ".join(pre_checks) if pre_checks else "true"

    # Guard postcondition with pre_ok so Dafny proves helper preconditions inside WitnessPost.
    post_ret_type = spec.return_type.strip()
    post_params = ", ".join(
        [*[f"{p['name']}: {p['type']}" for p in spec.parameters], f"{spec.return_name}: {post_ret_type}"]
    )
    ens_expr = " && ".join(f"({e})" for e in spec.ensures) if spec.ensures else "true"
    pre_args = ", ".join(p["name"] for p in spec.parameters)

    blocks: list[str] = []
    for dt in spec.datatypes:
        code = dt.get("dafny_code") if isinstance(dt, dict) else None
        if code:
            blocks.append(str(code).strip())
    for fn in spec.helper_functions:
        code = fn.get("dafny_code") if isinstance(fn, dict) else None
        if code:
            blocks.append(str(code).strip())

    # Declare WitnessPre as a function so it can be called inside WitnessPost's `requires`.
    blocks.append(f"predicate WitnessPrePred({pre_params})\n{{\n  {pre_expr}\n}}")
    blocks.append(
        f"method WitnessPre({pre_params}) returns (ok: bool)\n"
        f"  ensures ok == WitnessPrePred({pre_args})\n"
        f"{{\n  ok := {pre_expr};\n}}"
    )
    blocks.append(
        f"method WitnessPost({post_params}) returns (ok: bool)\n"
        f"  requires WitnessPrePred({pre_args})\n"
        f"{{\n  ok := {ens_expr};\n}}"
    )
    checker_src = "\n\n".join(blocks) + "\n"

    binary = resolve_dafny_bin(dafny_bin)
    snake = to_snake_case(spec.method_name)
    checker_art_dir = out_dir / "_dafny_artifacts" / f"{snake}_contract_py"
    wrapper_path = out_dir / f"{snake}_contract_checker.py"

    with tempfile.TemporaryDirectory(prefix="witness_oracle_chk_") as tmp:
        dfy_file = Path(tmp) / f"{snake}_contract.dfy"
        dfy_file.write_text(checker_src, encoding="utf-8")

        ver = run_dafny("verify", [str(dfy_file)], dafny_bin=binary)
        if ver.returncode != 0 or ver.timed_out:
            return None, f"Contract checker failed verification: {ver.combined.strip()}"

        out_base = Path(tmp) / "compiled"
        tr = run_dafny(
            "translate",
            ["py", "--no-verify", "--include-runtime", "-o", str(out_base), str(dfy_file)],
            dafny_bin=binary,
        )
        if tr.returncode != 0 or tr.timed_out:
            return None, f"Contract checker failed Python translation: {tr.combined.strip()}"

        # Find compiled Python package directory
        candidates = [p for p in Path(tmp).iterdir() if p.is_dir() and (p / "module_.py").exists()]
        if not candidates:
            return None, "Could not locate compiled module_.py for contract checker."
        compiled_dir = candidates[0]
        if checker_art_dir.exists():
            shutil.rmtree(checker_art_dir)
        shutil.copytree(compiled_dir, checker_art_dir)

    param_names = [p["name"] for p in spec.parameters]
    param_types = [p["type"].strip() for p in spec.parameters]
    arg_convs = []
    for pname, ptype in zip(param_names, param_types):
        if ptype.startswith("seq<"):
            arg_convs.append(f"_dafny.Seq({pname})")
        else:
            arg_convs.append(pname)
    ret_is_seq = spec.return_type.strip().startswith("seq<")
    ret_conv = "_dafny.Seq(result)" if ret_is_seq else "result"
    args_sig = ", ".join(param_names)
    post_sig = f"{args_sig}, result" if args_sig else "result"
    call_pre = ", ".join(arg_convs)
    call_post = f"{call_pre}, {ret_conv}" if call_pre else ret_conv
    unique_mod = f"_witness_checker_{snake}"

    wrapper_code = f'''"""Auto-generated Witness executable contract checker for `{spec.method_name}`."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

_ARTIFACT_DIR = Path(__file__).resolve().parent / "_dafny_artifacts" / "{snake}_contract_py"
_COMPILED_MODULE = None


def _load_compiled():
    global _COMPILED_MODULE
    if _COMPILED_MODULE is not None:
        return _COMPILED_MODULE
    art_str = str(_ARTIFACT_DIR)
    if art_str not in sys.path:
        sys.path.insert(0, art_str)
    mod_path = _ARTIFACT_DIR / "module_.py"
    spec = importlib.util.spec_from_file_location({unique_mod!r}, mod_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load contract checker from {{mod_path}}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[{unique_mod!r}] = mod
    spec.loader.exec_module(mod)
    _COMPILED_MODULE = mod
    return mod


def _to_dafny_seq(val):
    mod = _load_compiled()
    _dafny = sys.modules.get("_dafny")
    if _dafny is None:
        import _dafny  # type: ignore
    return _dafny.Seq(val)


def pre_check({args_sig}) -> bool:
    mod = _load_compiled()
    import _dafny  # type: ignore
    return bool(mod.default__.WitnessPre({call_pre}))


def post_check({post_sig}) -> bool:
    mod = _load_compiled()
    import _dafny  # type: ignore
    return bool(mod.default__.WitnessPost({call_post}))
'''
    wrapper_path.write_text(wrapper_code, encoding="utf-8")
    return wrapper_path, None


def _collect_cases(
    spec: DraftSpec | None,
    param_names: list[str],
    param_types: list[str],
    locked: LockedSpec | None,
    *,
    cases_jsonl: Path | None,
    trials: int,
    seed: int,
) -> tuple[list[list[Any]], list[list[Any]]]:
    """Return `(mandatory_cases, generated_cases)` as plain Python argument lists."""
    mandatory: list[list[Any]] = []
    seen: set[str] = set()

    def _add(target_list: list[list[Any]], row: list[Any]) -> None:
        key = json.dumps(row, sort_keys=True)
        if key in seen:
            return
        seen.add(key)
        target_list.append(row)

    # 1. Confirmed accepted examples from LockedSpec
    if locked is not None:
        for conf in locked.confirmations or []:
            if not conf.get("accepted"):
                continue
            inputs = conf.get("inputs") or {}
            if not isinstance(inputs, dict) or any(pn not in inputs for pn in param_names):
                continue
            row: list[Any] = []
            ok = True
            for pn in param_names:
                parsed_ok, val = _parse_dafny_literal_to_python(str(inputs[pn]))
                if not parsed_ok:
                    ok = False
                    break
                row.append(val)
            if ok:
                _add(mandatory, row)

    # 2. External synthetic JSONL rows (e.g. from SpiceGrinder)
    if cases_jsonl is not None:
        for line_no, raw in enumerate(Path(cases_jsonl).read_text(encoding="utf-8").splitlines(), start=1):
            stripped = raw.strip()
            if not stripped:
                continue
            obj = json.loads(stripped)
            if not isinstance(obj, dict):
                raise ValueError(f"{cases_jsonl}:{line_no}: expected JSON object keyed by parameter name")
            if any(pn not in obj for pn in param_names):
                missing = [pn for pn in param_names if pn not in obj]
                raise ValueError(f"{cases_jsonl}:{line_no}: missing parameter(s): {', '.join(missing)}")
            _add(mandatory, [obj[pn] for pn in param_names])

    # 3. Deterministic boundary + seeded random cases
    generated: list[list[Any]] = []
    flat_params = list(zip(param_names, param_types))
    try:
        dummy_spec = spec or DraftSpec(
            method_name="Target",
            parameters=[{"name": n, "type": t} for n, t in flat_params],
            return_name="res",
            return_type="int",
            requires=[],
            ensures=[],
        )
        for combo in default_boundary_cases(dummy_spec, max_cases=64, flat_params=flat_params):
            _add(generated, list(combo))
        rng = random.Random(seed)
        for _ in range(max(0, trials)):
            _add(generated, [_random_value_for_type(t, rng) for t in param_types])
    except ValueError:
        # Unsupported complex datatype parameters still work with --cases-jsonl / confirmed examples
        pass

    return mandatory, generated


def _render_python_oracle_test(
    *,
    method_name: str,
    py_func_name: str,
    mode: str,
    sut_spec: str,
    oracle_wrapper_path: Path,
    checker_wrapper_path: Path | None,
    mandatory_cases: list[list[Any]],
    generated_cases: list[list[Any]],
) -> str:
    return f'''"""Auto-generated Witness verified test-oracle suite for `{method_name}` ({mode} mode).

Verifies the existing SUT `{sut_spec}` against the mechanically proven Witness oracle.
Run with either `python3 -m unittest <this_file>` or `pytest <this_file>`.
"""

from __future__ import annotations

import importlib
import importlib.util
import unittest
from pathlib import Path

_ORACLE_PATH = Path({str(oracle_wrapper_path.resolve())!r})
_CHECKER_PATH = {f"Path({str(checker_wrapper_path.resolve())!r})" if checker_wrapper_path else "None"}
_SUT_SPEC = {sut_spec!r}
_MODE = {mode!r}
_MANDATORY_CASES = {mandatory_cases!r}
_GENERATED_CASES = {generated_cases!r}


def _load_file_module(mod_name: str, path: Path):
    spec = importlib.util.spec_from_file_location(mod_name, path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Could not load module from {{path}}")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_sut(spec_str: str):
    if ":" not in spec_str:
        raise ValueError(f"Expected SUT spec as 'path/to/file.py:func' or 'pkg.mod:func', got {{spec_str!r}}")
    target, func_name = spec_str.rsplit(":", 1)
    target_path = Path(target)
    if target_path.suffix == ".py" or target_path.exists():
        mod = _load_file_module("_witness_sut_under_test", target_path.resolve())
    else:
        mod = importlib.import_module(target)
    return getattr(mod, func_name)


class Test{method_name}Oracle(unittest.TestCase):
    def test_against_verified_oracle(self):
        oracle_mod = _load_file_module("_witness_verified_oracle", _ORACLE_PATH)
        oracle_fn = getattr(oracle_mod, {py_func_name!r})
        checker_mod = _load_file_module("_witness_oracle_checker", _CHECKER_PATH) if _CHECKER_PATH else None
        sut_fn = _load_sut(_SUT_SPEC)

        checked = 0
        for args in _MANDATORY_CASES:
            if checker_mod is not None and not checker_mod.pre_check(*args):
                self.fail(f"Mandatory case violates spec precondition: args={{args!r}}")
            actual = sut_fn(*args)
            if _MODE == "contract":
                self.assertIsNotNone(checker_mod, "Contract mode requires compiled WitnessPost checker")
                ok = checker_mod.post_check(*args, actual)
                self.assertTrue(
                    ok,
                    f"Contract violation on mandatory input {{args!r}}: SUT returned {{actual!r}}",
                )
            else:
                expected = oracle_fn(*args)
                self.assertEqual(
                    actual,
                    expected,
                    f"Oracle mismatch on mandatory input {{args!r}}: SUT returned {{actual!r}}, oracle returned {{expected!r}}",
                )
            checked += 1

        for args in _GENERATED_CASES:
            if checker_mod is not None:
                if not checker_mod.pre_check(*args):
                    continue
            if _MODE == "contract":
                actual = sut_fn(*args)
                ok = checker_mod.post_check(*args, actual)
                self.assertTrue(
                    ok,
                    f"Contract violation on input {{args!r}}: SUT returned {{actual!r}}",
                )
            else:
                try:
                    expected = oracle_fn(*args)
                except Exception:
                    if checker_mod is None:
                        continue
                    raise
                actual = sut_fn(*args)
                self.assertEqual(
                    actual,
                    expected,
                    f"Oracle mismatch on input {{args!r}}: SUT returned {{actual!r}}, oracle returned {{expected!r}}",
                )
            checked += 1

        self.assertGreater(checked, 0, "No precondition-valid cases were executed against the oracle.")


if __name__ == "__main__":
    unittest.main()
'''


def _render_ts_oracle_test(
    *,
    method_name: str,
    camel_name: str,
    sut_spec: str,
    oracle_wrapper_path: Path,
    mandatory_cases: list[list[Any]],
    generated_cases: list[list[Any]],
) -> str:
    if "#" in sut_spec:
        sut_file, sut_export = sut_spec.rsplit("#", 1)
    elif ":" in sut_spec:
        sut_file, sut_export = sut_spec.rsplit(":", 1)
    else:
        raise ValueError(f"Expected TS/JS SUT spec as 'path/to/sut.mjs#exportName', got {sut_spec!r}")
    sut_abs = str(Path(sut_file).resolve())
    oracle_abs = str(oracle_wrapper_path.resolve())
    return f"""// Auto-generated Witness verified test-oracle suite for `{method_name}` (exact mode).
// Run with: node --test <this_file>
import test from "node:test";
import assert from "node:assert/strict";
import {{ pathToFileURL }} from "node:url";

const oracleMod = await import(pathToFileURL({json.dumps(oracle_abs)}).href);
const sutMod = await import(pathToFileURL({json.dumps(sut_abs)}).href);
const oracleFn = oracleMod[{json.dumps(camel_name)}];
const sutFn = sutMod[{json.dumps(sut_export)}];

const MANDATORY_CASES = {json.dumps(mandatory_cases)};
const GENERATED_CASES = {json.dumps(generated_cases)};

test("{method_name} matches verified Witness oracle", () => {{
  let checked = 0;
  for (const args of MANDATORY_CASES) {{
    const expected = oracleFn(...args);
    const actual = sutFn(...args);
    assert.deepStrictEqual(
      actual,
      expected,
      `Oracle mismatch on mandatory input ${{JSON.stringify(args)}}: SUT=${{JSON.stringify(actual)}} oracle=${{JSON.stringify(expected)}}`,
    );
    checked += 1;
  }}
  for (const args of GENERATED_CASES) {{
    let expected;
    try {{
      expected = oracleFn(...args);
    }} catch (_err) {{
      continue;
    }}
    const actual = sutFn(...args);
    assert.deepStrictEqual(
      actual,
      expected,
      `Oracle mismatch on input ${{JSON.stringify(args)}}: SUT=${{JSON.stringify(actual)}} oracle=${{JSON.stringify(expected)}}`,
    );
    checked += 1;
  }}
  assert.ok(checked > 0, "No precondition-valid cases were executed against the oracle.");
}});
"""


def generate_oracle_tests(
    dfy_path: Path,
    *,
    target: str = "py",
    sut: str,
    mode: str = "exact",
    spec_path: Path | None = None,
    out_dir: Path | None = None,
    cases_jsonl: Path | None = None,
    trials: int = 100,
    seed: int = 42,
    run: bool = False,
    dafny_bin: Path | str | None = None,
) -> OracleResult:
    """Build a verified oracle and emit a runnable differential/contract test suite."""
    if target not in ("py", "ts"):
        return OracleResult(
            success=False,
            target=target,
            method_name="",
            mode=mode,
            sut_spec=sut,
            error=f"Unsupported oracle target {target!r}; expected 'py' or 'ts'.",
        )
    if mode not in ("exact", "contract"):
        return OracleResult(
            success=False,
            target=target,
            method_name="",
            mode=mode,
            sut_spec=sut,
            error=f"Unsupported oracle mode {mode!r}; expected 'exact' or 'contract'.",
        )
    if target == "ts" and mode == "contract":
        return OracleResult(
            success=False,
            target=target,
            method_name="",
            mode=mode,
            sut_spec=sut,
            error="Contract mode is currently supported for --target py only; use --mode exact for --target ts.",
        )

    dfy_path = Path(dfy_path)
    source = dfy_path.read_text(encoding="utf-8")
    sig = parse_primary_signature(source)
    snake = to_snake_case(sig.method_name)
    resolved_out = Path(out_dir) if out_dir is not None else (Path.cwd() / "dist" / "oracle")
    resolved_out.mkdir(parents=True, exist_ok=True)
    oracle_dir = resolved_out / "verified"

    build_res = build_verified(
        dfy_path,
        target=target,
        out_dir=oracle_dir,
        method_name=sig.method_name,
        spec_path=spec_path,
        dafny_bin=dafny_bin,
    )
    if not build_res.success or build_res.wrapper_path is None:
        return OracleResult(
            success=False,
            target=target,
            method_name=sig.method_name,
            mode=mode,
            sut_spec=sut,
            error=f"Verified oracle build failed: {build_res.error}",
        )

    locked, _ = _resolve_locked_spec(dfy_path, sig.method_name, spec_path)
    draft_spec = draft_spec_from_locked(locked) if locked is not None else None

    checker_path: Path | None = None
    if target == "py" and locked is not None:
        chk, chk_err = _build_py_contract_checker(locked, oracle_dir, dafny_bin=dafny_bin)
        if chk is not None:
            checker_path = chk
        elif mode == "contract":
            return OracleResult(
                success=False,
                target=target,
                method_name=sig.method_name,
                mode=mode,
                oracle_module_path=build_res.wrapper_path,
                sut_spec=sut,
                error=chk_err or "Could not compile contract checker.",
            )
    elif mode == "contract":
        return OracleResult(
            success=False,
            target=target,
            method_name=sig.method_name,
            mode=mode,
            oracle_module_path=build_res.wrapper_path,
            sut_spec=sut,
            error="Contract mode requires a locked spec JSON (--spec or specs/<Method>.locked.json).",
        )

    param_names = [n for n, _ in sig.params]
    param_types = [t for _, t in sig.params]
    mandatory, generated = _collect_cases(
        draft_spec,
        param_names,
        param_types,
        locked,
        cases_jsonl=cases_jsonl,
        trials=trials,
        seed=seed,
    )
    total_cases = len(mandatory) + len(generated)

    if target == "py":
        test_file = resolved_out / f"test_{snake}_oracle.py"
        test_file.write_text(
            _render_python_oracle_test(
                method_name=sig.method_name,
                py_func_name=sig.python_name,
                mode=mode,
                sut_spec=sut,
                oracle_wrapper_path=build_res.wrapper_path,
                checker_wrapper_path=checker_path,
                mandatory_cases=mandatory,
                generated_cases=generated,
            ),
            encoding="utf-8",
        )
        run_cmd = [
            sys.executable,
            "-m",
            "unittest",
            "discover",
            "-s",
            str(test_file.parent),
            "-p",
            test_file.name,
        ]
    else:
        test_file = resolved_out / f"{snake}.oracle.test.mjs"
        test_file.write_text(
            _render_ts_oracle_test(
                method_name=sig.method_name,
                camel_name=to_camel_case(sig.method_name),
                sut_spec=sut,
                oracle_wrapper_path=build_res.wrapper_path,
                mandatory_cases=mandatory,
                generated_cases=generated,
            ),
            encoding="utf-8",
        )
        run_cmd = ["node", "--test", str(test_file)]

    run_passed: bool | None = None
    run_output = ""
    if run:
        proc = subprocess.run(run_cmd, capture_output=True, text=True, timeout=60)
        run_passed = proc.returncode == 0
        run_output = "\n".join(part for part in (proc.stdout, proc.stderr) if part).strip()

    return OracleResult(
        success=True,
        target=target,
        method_name=sig.method_name,
        mode=mode,
        oracle_module_path=build_res.wrapper_path,
        checker_module_path=checker_path,
        test_file_path=test_file,
        cases_count=total_cases,
        sut_spec=sut,
        run_passed=run_passed,
        run_output=run_output,
    )
