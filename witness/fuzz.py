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
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from itertools import product
from pathlib import Path
from typing import Any

from witness.draft import DraftSpec

# Dafny's compiler always names the generated module "module_" (plus
# shared runtime support modules) regardless of the source .dfy filename.
# Without purging these before each import, Python's sys.modules cache
# silently serves a PREVIOUSLY compiled fixture's code for every
# subsequent one in the same process -- a real bug caught by running the
# full test suite together, not visible when running tests individually.
_DAFNY_MODULE_NAMES = ("module_", "_dafny", "System_")

DEFAULT_DAFNY_PATH = Path(__file__).resolve().parent.parent / ".toolchain" / "dafny" / "dafny"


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
    binary = dafny_bin or os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH
    subprocess.run(
        [str(binary), "build", "--no-verify", "--target:py", str(dfy_path), "--output", str(out_dir)],
        capture_output=True,
        text=True,
        check=True,
    )
    # `dafny build --output foo` produces a sibling `foo-py/` directory.
    return out_dir.parent / f"{out_dir.name}-py"


def _load_module(module_dir: Path):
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
        m = _load_module(compile_to_python(dfy_path, Path(tmp) / "compiled"))
        checker = getattr(m.default__, spec.checker)
        target = getattr(m.default__, spec.target)

        def try_case(args: tuple) -> str:
            return checker(*args).VerbatimString(False)

        trial_count = 0
        for case in spec.boundary_cases:
            trial_count += 1
            violated = try_case(case)
            if violated:
                output = _to_plain(target(*case))
                return FuzzResult("REFUTED", trial_count, case, output, violated)

        rng = random.Random(seed)
        for _ in range(trials):
            trial_count += 1
            args = tuple(rng.randint(a.min, a.max) for a in spec.args)
            violated = try_case(args)
            if violated:
                output = _to_plain(target(*args))
                return FuzzResult("REFUTED", trial_count, args, output, violated)

        return FuzzResult("UNKNOWN", trial_count)


_SKIP_SENTINEL = "__WITNESS_SKIP__"


def _dafny_py_attr(dafny_name: str) -> str:
    """Dafny's `--target:py` compiler escapes underscores by doubling them."""
    return dafny_name.replace("_", "__")


def generate_checker_dfy(spec: DraftSpec, checker_name: str | None = None) -> str:
    """Auto-generate a Dafny fuzz-checker method directly from a `DraftSpec`
    (or locked spec's `draft_spec`), eliminating hand-maintained `.witness.json`
    checker copies that can silently drift from `specs/<Name>.locked.json`.

    Explicitly guards `nat >= 0` and every `requires` clause first, returning a
    sentinel (`__WITNESS_SKIP__`) so out-of-domain fuzz inputs are skipped
    cleanly without triggering runtime errors (e.g. division by zero).
    """
    name = checker_name or f"WitnessCheck{spec.method_name}"
    params = ", ".join(f"{p['name']}: {p['type']}" for p in spec.parameters)
    call_args = ", ".join(p["name"] for p in spec.parameters)

    lines = [f"method {name}({params}) returns (violated: string)", "{"]
    for p in spec.parameters:
        if p["type"].strip() == "nat":
            lines.append(f'  if !({p["name"]} >= 0) {{ return "{_SKIP_SENTINEL}"; }}')
    for r in spec.requires:
        lines.append(f'  if !({r}) {{ return "{_SKIP_SENTINEL}"; }}')
    lines.append(f"  var {spec.return_name} := {spec.method_name}({call_args});")
    for e in spec.ensures:
        escaped = e.replace('"', '\\"')
        lines.append(f'  if !({e}) {{ return "{escaped}"; }}')
    lines.append('  return "";')
    lines.append("}")
    return "\n".join(lines)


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


def default_boundary_cases(spec: DraftSpec, max_cases: int = 64) -> list[tuple[Any, ...]]:
    """Derive deterministic boundary argument tuples directly from `spec.parameters`."""
    if not spec.parameters:
        return [()]
    pools = [_boundary_values_for_type(p["type"]) for p in spec.parameters]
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
    checker_name = f"WitnessCheck{spec.method_name}"
    checker_code = generate_checker_dfy(spec, checker_name=checker_name)
    combined_source = Path(dfy_path).read_text().rstrip() + "\n\n" + checker_code + "\n"

    with tempfile.TemporaryDirectory(prefix="witness_autofuzz_") as tmp:
        tmp_dfy = Path(tmp) / Path(dfy_path).name
        tmp_dfy.write_text(combined_source)
        m = _load_module(compile_to_python(tmp_dfy, Path(tmp) / "compiled", dafny_bin=dafny_bin))
        checker = getattr(m.default__, _dafny_py_attr(checker_name))
        target = getattr(m.default__, _dafny_py_attr(spec.method_name))

        def try_case(args: tuple[Any, ...]) -> str:
            return checker(*args).VerbatimString(False)

        trial_count = 0
        for case in default_boundary_cases(spec):
            violated = try_case(case)
            if violated == _SKIP_SENTINEL:
                continue
            trial_count += 1
            if violated:
                output = _to_plain(target(*case))
                return FuzzResult("REFUTED", trial_count, case, output, violated)

        rng = random.Random(seed)
        for _ in range(trials):
            args = tuple(_random_value_for_type(p["type"], rng) for p in spec.parameters)
            violated = try_case(args)
            if violated == _SKIP_SENTINEL:
                continue
            trial_count += 1
            if violated:
                output = _to_plain(target(*args))
                return FuzzResult("REFUTED", trial_count, args, output, violated)

        return FuzzResult("UNKNOWN", trial_count)
