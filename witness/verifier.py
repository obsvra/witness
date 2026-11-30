"""Thin wrapper around the pinned Dafny CLI.

Only distinguishes PASS/FAIL from Dafny's own exit code and output --
confirmed empirically (see tests/fixtures/refuted_drops_remainder.dfy vs
unknown_naive.dfy, both producing the identical "a postcondition could
not be proved" text) that Dafny's own output does NOT distinguish a
genuine bug (REFUTED) from an unresolved proof obligation (UNKNOWN).
Splitting FAIL into REFUTED/UNKNOWN is a separate concern -- the fuzz
harness described in DESIGN.md -- not handled here.
"""

from __future__ import annotations

import os
import subprocess
from dataclasses import dataclass
from pathlib import Path

DEFAULT_DAFNY_PATH = Path(__file__).resolve().parent.parent / ".toolchain" / "dafny" / "dafny"


@dataclass(frozen=True)
class VerifyResult:
    passed: bool
    exit_code: int
    raw_output: str


def verify(dfy_path: str | Path, dafny_bin: str | Path | None = None) -> VerifyResult:
    """Shell out to `dafny verify` and report pass/fail.

    dafny_bin resolution order: explicit argument, WITNESS_DAFNY_PATH
    env var, then the pinned toolchain path from witness-toolchain.lock.
    """
    binary = dafny_bin or os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH
    result = subprocess.run(
        [str(binary), "verify", str(dfy_path)],
        capture_output=True,
        text=True,
    )
    return VerifyResult(
        passed=result.returncode == 0,
        exit_code=result.returncode,
        raw_output=result.stdout + result.stderr,
    )
