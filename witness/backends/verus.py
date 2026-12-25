"""Experimental Verus prover backend (IR lowering + §0 trust gate seam)."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from witness.backends.base import BackendCapabilities, BackendVerifyResult, ProverBackend
from witness.sanity_gate import check_anti_cheat
from witness.spec_ir import SpecIR, lower_spec_ir_to_verus

if TYPE_CHECKING:
    from witness.lock import LockedSpec


class VerusBackend(ProverBackend):
    """Experimental Verus backend declaring staggered `("rs",)` target intent."""

    def __init__(self, *, verus_bin: str | None = None, timeout: float = 120.0) -> None:
        self._verus_bin = verus_bin
        self._timeout = timeout

    def capabilities(self) -> BackendCapabilities:
        return BackendCapabilities(
            name="verus",
            status="experimental",
            supported_build_targets=("rs",),
            supports_symbolic_critique=False,
            supports_proof_synthesis=False,
            supports_audit_command=False,
            notes="Experimental IR lowering and §0 trust gate; requires local verus binary to verify.",
        )

    def lower_spec(self, ir: SpecIR) -> str:
        return lower_spec_ir_to_verus(ir)

    def check_trust_gates(
        self,
        source_text: str,
        *,
        source_path: Path | None = None,
        locked_spec: LockedSpec | None = None,
    ) -> tuple[bool, list[str]]:
        del source_path, locked_spec
        cheat = check_anti_cheat(source_text, backend="verus")
        if not cheat.passed:
            return (False, cheat.format_errors())
        return (True, [])

    def _resolve_binary(self) -> str | None:
        if self._verus_bin:
            return self._verus_bin
        env_bin = os.environ.get("WITNESS_VERUS_PATH")
        if env_bin:
            return env_bin
        return shutil.which("verus")

    def verify_source(
        self,
        source_text: str,
        *,
        locked_spec: LockedSpec | None = None,
    ) -> BackendVerifyResult:
        ok, gate_errors = self.check_trust_gates(source_text, locked_spec=locked_spec)
        if not ok:
            return BackendVerifyResult(
                passed=False,
                verdict="ERROR",
                exit_code=1,
                raw_output="\n".join(gate_errors),
                trust_gates_passed=False,
                trust_gate_errors=tuple(gate_errors),
            )
        with tempfile.TemporaryDirectory(prefix="witness_verus_") as tmp:
            rs_path = Path(tmp) / "candidate.rs"
            rs_path.write_text(source_text, encoding="utf-8")
            return self.verify_file(rs_path, locked_spec=locked_spec)

    def verify_file(
        self,
        source_path: Path | str,
        *,
        locked_spec: LockedSpec | None = None,
    ) -> BackendVerifyResult:
        path = Path(source_path)
        try:
            source_text = path.read_text(encoding="utf-8")
        except OSError as exc:
            return BackendVerifyResult(
                passed=False,
                verdict="ERROR",
                exit_code=3,
                raw_output=f"Cannot read {path}: {exc}",
                trust_gates_passed=False,
                trust_gate_errors=(f"Cannot read {path}: {exc}",),
            )

        ok, gate_errors = self.check_trust_gates(source_text, source_path=path, locked_spec=locked_spec)
        if not ok:
            return BackendVerifyResult(
                passed=False,
                verdict="ERROR",
                exit_code=1,
                raw_output="\n".join(gate_errors),
                trust_gates_passed=False,
                trust_gate_errors=tuple(gate_errors),
            )

        binary = self._resolve_binary()
        if not binary:
            return BackendVerifyResult(
                passed=False,
                verdict="ERROR",
                exit_code=3,
                raw_output="Verus binary not installed (set WITNESS_VERUS_PATH or install `verus` on PATH).",
                trust_gates_passed=True,
            )

        try:
            proc = subprocess.run(
                [binary, str(path)],
                capture_output=True,
                text=True,
                timeout=self._timeout,
            )
        except subprocess.TimeoutExpired:
            return BackendVerifyResult(
                passed=False,
                verdict="ERROR",
                exit_code=3,
                raw_output=f"verus timed out after {self._timeout}s",
                timed_out=True,
                trust_gates_passed=True,
            )
        except OSError as exc:
            return BackendVerifyResult(
                passed=False,
                verdict="ERROR",
                exit_code=3,
                raw_output=f"Failed to execute verus binary {binary!r}: {exc}",
                trust_gates_passed=True,
            )

        passed = proc.returncode == 0
        return BackendVerifyResult(
            passed=passed,
            verdict="VERIFIED" if passed else "FAILED",
            exit_code=proc.returncode,
            raw_output=proc.stdout + proc.stderr,
            trust_gates_passed=True,
        )
