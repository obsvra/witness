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

from witness.sanity_gate import DEFAULT_DAFNY_PATH, check_anti_cheat, run_dafny_audit

DEFAULT_TOOLCHAIN_DAFNY_PATH = DEFAULT_DAFNY_PATH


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
    binary = dafny_bin or os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_TOOLCHAIN_DAFNY_PATH
    src_path = Path(dfy_path)
    source = src_path.read_text()
    cheat = check_anti_cheat(source, backend="dafny")
    if not cheat.passed:
        return VerifyResult(
            passed=False,
            exit_code=1,
            raw_output="\n".join(cheat.format_errors()),
        )

    audit = run_dafny_audit(src_path, dafny_bin=binary)
    if not audit.passed:
        return VerifyResult(
            passed=False,
            exit_code=1,
            raw_output="\n".join(audit.format_errors()),
        )

    result = subprocess.run(
        [str(binary), "verify", str(src_path)],
        capture_output=True,
        text=True,
    )
    return VerifyResult(
        passed=result.returncode == 0,
        exit_code=result.returncode,
        raw_output=result.stdout + result.stderr,
    )
