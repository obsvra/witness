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

from dataclasses import dataclass
from pathlib import Path

from witness.dafny_runner import DEFAULT_DAFNY_PATH, resolve_dafny_bin, run_dafny
from witness.sanity_gate import check_anti_cheat, run_dafny_audit


@dataclass(frozen=True)
class VerifyResult:
    passed: bool
    exit_code: int
    raw_output: str
    timed_out: bool = False


def verify(dfy_path: str | Path, dafny_bin: str | Path | None = None) -> VerifyResult:
    """Shell out to `dafny verify` and report pass/fail.

    dafny_bin resolution order: explicit argument, WITNESS_DAFNY_PATH
    env var, then the pinned toolchain path from witness-toolchain.lock.
    """
    binary = resolve_dafny_bin(dafny_bin)
    src_path = Path(dfy_path)
    try:
        raw_source = src_path.read_text(encoding="utf-8")
    except OSError as exc:
        return VerifyResult(passed=False, exit_code=2, raw_output=f"Cannot read {src_path}: {exc}")

    cheat = check_anti_cheat(raw_source, backend="dafny")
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

    res = run_dafny("verify", [str(src_path)], dafny_bin=binary)
    return VerifyResult(
        passed=res.returncode == 0 and not res.timed_out,
        exit_code=res.returncode,
        raw_output=res.combined,
        timed_out=res.timed_out,
    )
