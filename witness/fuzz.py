"""Fuzz harness disambiguating Dafny's FAIL verdict into REFUTED vs UNKNOWN.

Dafny's own verifier output can't tell "definitely wrong" from "couldn't
prove it" -- confirmed empirically in test_verifier.py, where a genuinely
buggy implementation and a correct-but-under-annotated one produce
byte-for-byte identical error text. This harness compiles the
implementation to Python (`dafny build --target:py`) and property-tests
it against a per-function checker method -- itself Dafny code, evaluating
the function's own ensures clauses and returning "" (clean) or the name
of the first violated clause. That's the whole point: this file contains
ZERO hand-ported spec predicates, for any function, ever. Compare to the
first version of this module, which hand-wrote each SplitPayment check
directly in Python -- exactly the sync-drift risk HARNESS.md warned
about, now eliminated by construction rather than just avoided by
convention.

Per-function configuration (which method to call, its argument domains,
which checker method to invoke) lives in a sidecar `<name>.witness.json`
file next to the `.dfy` source -- see load_fuzz_spec. Checker methods are
hand-written for now; stage [5] lowering would eventually generate them
automatically from the locked spec.
"""

from __future__ import annotations

import importlib
import json
import os
import random
import re
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass
from itertools import product
from pathlib import Path
from typing import Any

from witness.contract_bind import (
    _extract_balanced,
    _extract_datatypes,
    _extract_functions,
    _extract_methods,
    _parse_params,
    _split_top_level_commas,
    strip_dafny_comments,
)
from witness.dafny_runner import DEFAULT_DAFNY_PATH, default_dafny_timeout, resolve_dafny_bin
from witness.draft import DraftSpec

# Dafny's compiler always names the generated module "module_" (plus
# shared runtime support modules) regardless of the source .dfy filename.
# Without purging these before each import, Python's sys.modules cache
# silently serves a PREVIOUSLY compiled fixture's code for every
# subsequent one in the same process -- a real bug caught by running the
# full test suite together, not visible when running tests individually.
_DAFNY_MODULE_NAMES = ("module_", "_dafny", "System_")
_DAFNY_IMPORT_LOCK = threading.RLock()


@dataclass(frozen=True)
class ArgDomain:
    name: str
    min: int
    max: int


@dataclass(frozen=True)
class FuzzSpec:
    target: str
    checker: str
    args: list[ArgDomain]
    boundary_cases: list[tuple[int, ...]]


@dataclass(frozen=True)
class FuzzResult:
    verdict: str  # "REFUTED" or "UNKNOWN"
    trials_run: int
    witness_input: tuple | None = None
    witness_output: object | None = None
    failed_check: str | None = None


def spec_path_for(dfy_path: Path) -> Path:
    """Sidecar spec convention: foo.dfy -> foo.witness.json, same directory."""
    return dfy_path.parent / (dfy_path.stem + ".witness.json")


def load_fuzz_spec(spec_path: Path) -> FuzzSpec:
    data = json.loads(spec_path.read_text())
    args = [ArgDomain(**a) for a in data["args"]]
    boundary_cases = [tuple(bc) for bc in data.get("boundary_cases", [])]
    return FuzzSpec(target=data["target"], checker=data["checker"], args=args, boundary_cases=boundary_cases)


def compile_to_python(dfy_path: Path, out_dir: Path, dafny_bin: Path | str | None = None) -> Path:
    """Compile a .dfy file to Python via `dafny build`, return the importable module dir.

    Uses --no-verify: this harness exists specifically to compile and
    fuzz-test code that FAILED verification, so gating the build on
    verification succeeding would defeat the entire purpose.
    """
    binary = resolve_dafny_bin(dafny_bin)
    subprocess.run(
        [str(binary), "build", "--no-verify", "--target:py", str(dfy_path), "--output", str(out_dir)],
        capture_output=True,
        text=True,
        check=True,
        timeout=default_dafny_timeout(),
    )
    # `dafny build --output foo` produces a sibling `foo-py/` directory.
    return out_dir.parent / f"{out_dir.name}-py"


_CHECKER_SUBPROCESS_SCRIPT = """
import json
import sys

module_dir = sys.argv[1]
method_name = sys.argv[2]
arg_values = json.loads(sys.stdin.read())
sys.path.insert(0, module_dir)
import module_ as m

fn = getattr(m.default__, method_name)
violated = fn(*arg_values).VerbatimString(False)
print(json.dumps({"violated": violated}))
""".strip()

_FUZZ_SUBPROCESS_SCRIPT = """
import json
import sys

payload = json.loads(sys.stdin.read())
sys.path.insert(0, payload["module_dir"])
import module_ as m

def _to_plain(val):
    if val is None or isinstance(val, (bool, int, float, str)):
        return val
    if isinstance(val, bytes):
        return val.decode("utf-8", errors="replace")
    try:
        return [_to_plain(x) for x in val]
    except TypeError:
        return str(val)

checker = getattr(m.default__, payload["checker_name"])
target = getattr(m.default__, payload["target_name"])
skip_sentinel = payload.get("skip_sentinel")

def _run():
    trial_count = 0
    for raw_case in payload["boundary_cases"] + payload["random_cases"]:
        case = tuple(raw_case)
        violated = checker(*case).VerbatimString(False)
        if skip_sentinel is not None and violated == skip_sentinel:
            continue
        trial_count += 1
        if violated:
            output = _to_plain(target(*case))
            print(json.dumps({
                "verdict": "REFUTED",
                "trials_run": trial_count,
                "witness_input": list(case),
                "witness_output": output,
                "failed_check": violated,
            }))
            return
    print(json.dumps({"verdict": "UNKNOWN", "trials_run": trial_count}))

_run()
""".strip()


def run_compiled_checker_subprocess(
    module_dir: Path,
    method_name: str,
    arg_values: list[Any] | tuple[Any, ...],
) -> str:
    """Invoke a compiled Dafny Python checker inside an isolated child process.

    Prevents global ``sys.path`` / ``sys.modules['module_']`` races across threads.
    """
    proc = subprocess.run(
        [sys.executable, "-c", _CHECKER_SUBPROCESS_SCRIPT, str(module_dir), method_name],
        input=json.dumps(list(arg_values)),
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"Compiled checker {method_name} failed in subprocess: {detail}")
    data = json.loads(proc.stdout)
    return str(data["violated"])


def run_compiled_fuzz_subprocess(
    module_dir: Path,
    checker_name: str,
    target_name: str,
    boundary_cases: list[list[Any]],
    random_cases: list[list[Any]],
    skip_sentinel: str | None = None,
) -> FuzzResult:
    """Execute boundary and random fuzz trials inside an isolated child process."""
    payload = {
        "module_dir": str(module_dir),
        "checker_name": checker_name,
        "target_name": target_name,
        "boundary_cases": boundary_cases,
        "random_cases": random_cases,
        "skip_sentinel": skip_sentinel,
    }
    proc = subprocess.run(
        [sys.executable, "-c", _FUZZ_SUBPROCESS_SCRIPT],
        input=json.dumps(payload),
        capture_output=True,
        text=True,
        check=False,
        timeout=120,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"Compiled fuzzer ({checker_name}) failed in subprocess: {detail}")
    data = json.loads(proc.stdout)
    witness_in = tuple(data["witness_input"]) if data.get("witness_input") is not None else None
    return FuzzResult(
        verdict=data["verdict"],
        trials_run=data["trials_run"],
        witness_input=witness_in,
        witness_output=data.get("witness_output"),
        failed_check=data.get("failed_check"),
    )


def _load_module(module_dir: Path):
    with _DAFNY_IMPORT_LOCK:
        for name in list(sys.modules):
            if name in _DAFNY_MODULE_NAMES:
                del sys.modules[name]
        sys.path[:] = [p for p in sys.path if not p.endswith("-py")]
        sys.path.insert(0, str(module_dir))
        importlib.invalidate_caches()
        import module_ as m  # type: ignore

        return m


def _to_plain(value):
    """Best-effort conversion of a Dafny runtime value to something
    printable/comparable in Python, without needing to know the function's
    output type ahead of time -- Seq-like values become lists, everything
    else passes through unchanged."""
    try:
        return list(value)
    except TypeError:
        return value


def fuzz(dfy_path: Path, spec: FuzzSpec, trials: int = 2000, seed: int | None = None) -> FuzzResult:
    """Disambiguate a Dafny FAIL verdict via property testing against `spec`.

    Fully generic: no reference to any specific function's name, argument
    shape, or predicates anywhere in this function.
    """
    with tempfile.TemporaryDirectory() as tmp:
        module_dir = compile_to_python(dfy_path, Path(tmp) / "compiled")
        boundary_cases = [list(case) for case in spec.boundary_cases]
        rng = random.Random(seed)
        random_cases = [[rng.randint(a.min, a.max) for a in spec.args] for _ in range(trials)]
        return run_compiled_fuzz_subprocess(
            module_dir,
            spec.checker,
            spec.target,
            boundary_cases,
            random_cases,
        )


_SKIP_SENTINEL = "__WITNESS_SKIP__"


def _dafny_py_attr(dafny_name: str) -> str:
    """Dafny's `--target:py` compiler escapes underscores by doubling them."""
    return dafny_name.replace("_", "__")


def _parse_single_ctor_records(sources: list[str]) -> dict[str, tuple[str, list[tuple[str, str]]]]:
    """Extract single-constructor record datatypes `datatype D = D(f1: T1, ...)`."""
    records: dict[str, tuple[str, list[tuple[str, str]]]] = {}
    rec_re = re.compile(
        r"\bdatatype\s+([A-Za-z_][A-Za-z0-9_']*)\s*=\s*([A-Za-z_][A-Za-z0-9_']*)\s*\(",
    )
    for src in sources:
        clean = strip_dafny_comments(src)
        for m in rec_re.finditer(clean):
            dt_name = m.group(1)
            ctor_name = m.group(2)
            # Only treat as single-constructor record if no `|` alternative follows right after `(...)`.
            inner, close_idx = _extract_balanced(clean, m.end() - 1, "(", ")")
            after = clean[close_idx + 1 :].lstrip()
            if after.startswith("|"):
                continue
            fields = _parse_params(inner)
            if fields:
                records[dt_name] = (ctor_name, fields)
    return records


def _flatten_parameters(
    spec: DraftSpec,
    records: dict[str, tuple[str, list[tuple[str, str]]]],
) -> tuple[list[tuple[str, str]], list[str], list[str]]:
    """Flatten single-constructor datatype params into primitive fields + Dafny setup lines."""
    flat_params: list[tuple[str, str]] = []
    setup_lines: list[str] = []
    nat_guards: list[str] = []
    for p in spec.parameters:
        pname = p["name"]
        ptype = p["type"].strip()
        if ptype in records:
            ctor, fields = records[ptype]
            field_args: list[str] = []
            for fname, ftype in fields:
                flat_name = f"{pname}__{fname}"
                flat_params.append((flat_name, ftype))
                field_args.append(flat_name)
                if ftype.strip() == "nat":
                    nat_guards.append(flat_name)
            setup_lines.append(f"  var {pname} := {ctor}({', '.join(field_args)});")
        else:
            flat_params.append((pname, ptype))
            if ptype == "nat":
                nat_guards.append(pname)
    return flat_params, setup_lines, nat_guards


def generate_checker_dfy(
    spec: DraftSpec,
    checker_name: str | None = None,
    *,
    impl_source: str | None = None,
    include_target_wrapper: bool = False,
) -> str:
    """Auto-generate a Dafny fuzz-checker method directly from a `DraftSpec`
    (or locked spec's `draft_spec`), supporting multi-return implementations
    and single-constructor record datatypes.

    Explicitly guards `nat >= 0` and every `requires` clause first, returning a
    sentinel (`__WITNESS_SKIP__`) so out-of-domain fuzz inputs are skipped
    cleanly without triggering runtime errors (e.g. division by zero).
    """
    name = checker_name or f"WitnessCheck{spec.method_name}"
    blocks: list[str] = []

    dt_sources = [str(dt.get("dafny_code", "")) for dt in spec.datatypes if isinstance(dt, dict)]
    if impl_source:
        clean_impl = strip_dafny_comments(impl_source)
        existing_dts = set(_extract_datatypes(clean_impl))
        existing_fns = set(_extract_functions(clean_impl))
        for dt in spec.datatypes:
            if isinstance(dt, dict) and dt.get("name") and dt["name"] not in existing_dts and dt.get("dafny_code"):
                blocks.append(str(dt["dafny_code"]).strip())
        for fn in spec.helper_functions:
            if isinstance(fn, dict) and fn.get("name") and fn["name"] not in existing_fns and fn.get("dafny_code"):
                blocks.append(str(fn["dafny_code"]).strip())
        dt_sources.append(impl_source)
        impl_methods = _extract_methods(clean_impl)
        impl_returns = impl_methods.get(spec.method_name, {}).get("returns", [])
    else:
        impl_returns = []

    records = _parse_single_ctor_records(dt_sources)
    flat_params, setup_lines, nat_guards = _flatten_parameters(spec, records)

    params = ", ".join(f"{pname}: {ptype}" for pname, ptype in flat_params)
    call_args = ", ".join(p["name"] for p in spec.parameters)

    lines = [f"method {name}({params}) returns (violated: string)", "{"]
    for ng in nat_guards:
        lines.append(f'  if !({ng} >= 0) {{ return "{_SKIP_SENTINEL}"; }}')
    lines.extend(setup_lines)
    for r in spec.requires:
        lines.append(f'  if !({r}) {{ return "{_SKIP_SENTINEL}"; }}')

    is_tuple_spec = spec.return_type.strip().startswith("(") and spec.return_type.strip().endswith(")")
    if len(impl_returns) > 1 and is_tuple_spec:
        ret_vars = ", ".join(f"w_ret_{i}" for i in range(len(impl_returns)))
        lines.append(f"  var {ret_vars} := {spec.method_name}({call_args});")
        lines.append(f"  var {spec.return_name} := ({ret_vars});")
    else:
        lines.append(f"  var {spec.return_name} := {spec.method_name}({call_args});")

    for e in spec.ensures:
        escaped = e.replace('"', '\\"')
        lines.append(f'  if !({e}) {{ return "{escaped}"; }}')
    lines.append('  return "";')
    lines.append("}")
    blocks.append("\n".join(lines))

    if include_target_wrapper and (setup_lines or len(impl_returns) > 1):
        wrapper_name = f"WitnessTarget{spec.method_name}"
        if len(impl_returns) > 1:
            ret_sig = ", ".join(f"w_out_{i}: {rtype}" for i, (_, rtype) in enumerate(impl_returns))
            ret_lhs = ", ".join(f"w_out_{i}" for i in range(len(impl_returns)))
        else:
            ret_sig = f"w_out_0: {spec.return_type}"
            ret_lhs = "w_out_0"
        wlines = [f"method {wrapper_name}({params}) returns ({ret_sig})", "{"]
        wlines.extend(setup_lines)
        wlines.append(f"  {ret_lhs} := {spec.method_name}({call_args});")
        wlines.append("}")
        blocks.append("\n".join(wlines))

    return "\n\n".join(blocks)


def _boundary_values_for_type(dafny_type: str) -> list[Any]:
    t = dafny_type.strip()
    if t == "nat":
        return [0, 1, 2, 10, 100]
    if t == "int":
        return [-10, -1, 0, 1, 10]
    if t == "bool":
        return [False, True]
    if t == "seq<nat>":
        return [[], [0], [1], [1, 2], [5, 2, 1]]
    if t == "seq<int>":
        return [[], [-1, 0, 1], [2, 1]]
    raise ValueError(f"Unsupported parameter type for auto-fuzzing: {dafny_type!r}")


def _random_value_for_type(dafny_type: str, rng: random.Random) -> Any:
    t = dafny_type.strip()
    if t == "nat":
        return rng.randint(0, 100)
    if t == "int":
        return rng.randint(-50, 50)
    if t == "bool":
        return rng.choice([False, True])
    if t == "seq<nat>":
        return [rng.randint(0, 20) for _ in range(rng.randint(0, 5))]
    if t == "seq<int>":
        return [rng.randint(-10, 10) for _ in range(rng.randint(0, 5))]
    raise ValueError(f"Unsupported parameter type for auto-fuzzing: {dafny_type!r}")


def default_boundary_cases(
    spec: DraftSpec,
    max_cases: int = 64,
    *,
    flat_params: list[tuple[str, str]] | None = None,
) -> list[tuple[Any, ...]]:
    """Derive deterministic boundary argument tuples directly from `spec.parameters`."""
    params = flat_params if flat_params is not None else [(p["name"], p["type"]) for p in spec.parameters]
    if not params:
        return [()]
    pools = [_boundary_values_for_type(ptype) for _, ptype in params]
    cases: list[tuple[Any, ...]] = []
    for combo in product(*pools):
        cases.append(combo)
        if len(cases) >= max_cases:
            break
    return cases


def fuzz_against_spec(
    dfy_path: Path,
    spec: DraftSpec,
    *,
    trials: int = 500,
    seed: int | None = None,
    dafny_bin: Path | str | None = None,
) -> FuzzResult:
    """Disambiguate a Dafny FAIL verdict using a checker auto-generated from `spec`.

    Requires zero hand-written checker code or `.witness.json` sidecar file:
    appends `generate_checker_dfy(spec)` to a temp copy of `dfy_path`, compiles
    via `dafny build --no-verify --target:py`, and tests boundary + random inputs.
    """
    raw_impl = Path(dfy_path).read_text(encoding="utf-8")
    checker_name = f"WitnessCheck{spec.method_name}"
    checker_code = generate_checker_dfy(
        spec,
        checker_name=checker_name,
        impl_source=raw_impl,
        include_target_wrapper=True,
    )
    dt_sources = [str(dt.get("dafny_code", "")) for dt in spec.datatypes if isinstance(dt, dict)] + [raw_impl]
    records = _parse_single_ctor_records(dt_sources)
    flat_params, setup_lines, _ = _flatten_parameters(spec, records)
    impl_methods = _extract_methods(strip_dafny_comments(raw_impl))
    impl_returns = impl_methods.get(spec.method_name, {}).get("returns", [])
    target_name = f"WitnessTarget{spec.method_name}" if (setup_lines or len(impl_returns) > 1) else spec.method_name
    combined_source = raw_impl.rstrip() + "\n\n" + checker_code + "\n"

    with tempfile.TemporaryDirectory(prefix="witness_autofuzz_") as tmp:
        tmp_dfy = Path(tmp) / Path(dfy_path).name
        tmp_dfy.write_text(combined_source)
        module_dir = compile_to_python(tmp_dfy, Path(tmp) / "compiled", dafny_bin=dafny_bin)
        boundary_cases = [list(case) for case in default_boundary_cases(spec, flat_params=flat_params)]
        rng = random.Random(seed)
        random_cases = [
            [_random_value_for_type(ptype, rng) for _, ptype in flat_params]
            for _ in range(trials)
        ]
        return run_compiled_fuzz_subprocess(
            module_dir,
            _dafny_py_attr(checker_name),
            _dafny_py_attr(target_name),
            boundary_cases,
            random_cases,
            skip_sentinel=_SKIP_SENTINEL,
        )
