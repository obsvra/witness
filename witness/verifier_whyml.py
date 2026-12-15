"""Thin wrapper around `why3 prove`, the Why3-track equivalent of
verifier.py's role for Dafny.

Only distinguishes PASS/FAIL from why3's own exit code -- confirmed
empirically (2026-08-25): exit 0 with "Valid" on a correct candidate,
non-zero with "Unknown" on a buggy one, no counterexample surfaced by
default. Splitting FAIL into REFUTED/UNKNOWN is fuzz_whyml.py's job, not
this one -- same separation of concerns as verifier.py/fuzz.py.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

DEFAULT_WHY3_PATH = "why3"
DEFAULT_PROVER = "Alt-Ergo,2.6.3"


@dataclass(frozen=True)
class VerifyResult:
    passed: bool
    exit_code: int
    raw_output: str


def verify(
    mlw_path: str | Path, why3_bin: str | None = None, prover: str = DEFAULT_PROVER, timelimit: float | None = None
) -> VerifyResult:
    """Shell out to `why3 prove` and report pass/fail.

    why3_bin resolution order: explicit argument, WITNESS_WHY3_PATH env
    var, then bare "why3" on PATH (see syntax_gate.py's DEFAULT_WHY3_PATH
    docstring for why there's no pinned-path default the way Dafny has).

    `timelimit` (seconds) is exposed mainly for testing the UNKNOWN path
    deterministically -- a real, legitimate cause of Unknown in practice
    (not every Unknown is genuine undecidability; a lot of them are a
    prover running out of time on something it could have discharged
    given longer), not just a Dafny-side-only concern.
    """
    binary = why3_bin or os.environ.get("WITNESS_WHY3_PATH") or DEFAULT_WHY3_PATH
    cmd = [binary, "prove", "-P", prover, str(mlw_path)]
    if timelimit is not None:
        cmd += ["-t", str(timelimit)]
    result = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=max(60.0, float(timelimit or 0) + 30.0),
    )
    return VerifyResult(
        passed=result.returncode == 0,
        exit_code=result.returncode,
        raw_output=result.stdout + result.stderr,
    )
