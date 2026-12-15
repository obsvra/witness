"""REFUTED vs UNKNOWN disambiguation for the WhyML/Why3 track -- the
Why3-backend equivalent of witness/fuzz.py's role for Dafny.

Two-tier, as decided in the project plan:
1. Try `why3 prove --check-ce` first -- free when it works, and uses a
   witness the prover itself found rather than a randomly-guessed one.
2. Fall back to the same boundary-cases-then-random-trials methodology
   already proven in fuzz.py, executing each trial via
   `why3 execute --rac` directly against the real candidate -- no
   compile step, no extraction, none of the sys.modules handling the
   Dafny path needs only because it requires a compile-to-Python round
   trip.

Real, honest finding from live testing this session (2026-08-25): tier 1
has not yet produced a single VALIDATED counterexample against Alt-Ergo
2.6.3 -- every counterexample model it did manage to produce came back
explicitly flagged "could not be verified" by why3 itself. Tier 1 is
kept because it's free and the toolchain may do better on other failure
shapes or future versions, but tier 2 is doing all the confirmed real
work today. Treated conservatively: an unvalidated or absent
counterexample falls through to fuzzing rather than being trusted.
"""

from __future__ import annotations

import random
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

from witness.fuzz import ArgDomain, FuzzResult

DEFAULT_WHY3_PATH = "why3"
DEFAULT_PROVER = "Alt-Ergo,2.6.3,counterexamples"


@dataclass(frozen=True)
class WhyMLFuzzSpec:
    target: str
    return_name: str
    args: list[ArgDomain]
    boundary_cases: list[tuple] = field(default_factory=list)


def _module_name(target: str) -> str:
    """Matches DraftSpec.to_whyml()'s module-naming convention -- the
    implementation module for a given function is expected to use the
    same convention as the locked spec it's implementing."""
    return target[0].upper() + target[1:]


def _check_ce(mlw_path: Path, why3_bin: str, prover: str) -> dict[str, str] | None:
    """Try why3's own counterexample-from-failed-proof mechanism.

    Returns a parsed {var: value} witness if why3 produced a genuinely
    VALIDATED counterexample. Returns None if it found nothing, or found
    something it explicitly couldn't validate -- callers must fall
    through to fuzzing in the None case, not trust an unvalidated model.
    """
    result = subprocess.run(
        [why3_bin, "prove", "-P", prover, "--check-ce", str(mlw_path)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    output = result.stdout + result.stderr
    if "could not be verified" in output or "counterexample" not in output.lower():
        return None

    witness: dict[str, str] = {}
    for match in re.finditer(r"^\s*(\w+)\s*:\s*\w+\s*=\s*(.+)$", output, re.MULTILINE):
        witness[match.group(1)] = match.group(2).strip()
    return witness or None


def _execute_trial(
    mlw_path: Path, why3_bin: str, target: str, return_name: str, args: tuple
) -> tuple[bool, object | None, str | None]:
    """Run one concrete trial via `why3 execute --rac`.

    Returns (violated, output_value, failed_clause_text). A postcondition
    RAC "cannot be evaluated" warning is NOT treated as a violation --
    confirmed live this session that it appears on both correct and
    buggy candidates alike and doesn't block correct disambiguation via
    the exit code and "failed at" text.
    """
    module = _module_name(target)
    call = f"{target} {' '.join(str(a) for a in args)}"
    result = subprocess.run(
        [why3_bin, "execute", "--rac", f"--use={module}", str(mlw_path), call],
        capture_output=True,
        text=True,
        timeout=30,
    )
    output = result.stdout + result.stderr

    if result.returncode != 0 and "failed at" in output:
        term_match = re.search(r"Term:\s*(.+)", output)
        failed_clause = term_match.group(1).strip() if term_match else None
        variables_match = re.search(r"Variables:\s*(.+)", output)
        output_value = None
        if variables_match:
            for pair in variables_match.group(1).split(","):
                if "->" not in pair:
                    continue
                name, value = pair.split("->", 1)
                if name.strip() == return_name:
                    output_value = value.strip()
        return True, output_value, failed_clause

    return False, None, None


def fuzz_whyml(
    mlw_path: Path,
    spec: WhyMLFuzzSpec,
    why3_bin: str = DEFAULT_WHY3_PATH,
    prover: str = DEFAULT_PROVER,
    trials: int = 2000,
    seed: int | None = None,
) -> FuzzResult:
    """Disambiguate a Why3 FAIL verdict via check-ce, then property
    testing, against `spec`. Fully generic: no reference to any specific
    function's name, argument shape, or predicates anywhere in this
    function -- same design principle as fuzz.py's fuzz()."""
    ce_witness = _check_ce(mlw_path, why3_bin, prover)
    if ce_witness is not None:
        witness_input = tuple(ce_witness.get(a.name) for a in spec.args)
        witness_output = ce_witness.get(spec.return_name)
        return FuzzResult("REFUTED", 0, witness_input, witness_output, "prover-derived counterexample")

    trial_count = 0
    for case in spec.boundary_cases:
        trial_count += 1
        violated, output, clause = _execute_trial(mlw_path, why3_bin, spec.target, spec.return_name, case)
        if violated:
            return FuzzResult("REFUTED", trial_count, case, output, clause)

    rng = random.Random(seed)
    for _ in range(trials):
        trial_count += 1
        args = tuple(rng.randint(a.min, a.max) for a in spec.args)
        violated, output, clause = _execute_trial(mlw_path, why3_bin, spec.target, spec.return_name, args)
        if violated:
            return FuzzResult("REFUTED", trial_count, args, output, clause)

    return FuzzResult("UNKNOWN", trial_count)
