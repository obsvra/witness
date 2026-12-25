"""Primary Dafny prover backend wrapping all existing Witness Dafny tooling."""

from __future__ import annotations

from pathlib import Path
from typing import TYPE_CHECKING, Any

from witness.backends.base import BackendCapabilities, BackendVerifyResult, ProverBackend
from witness.build import SUPPORTED_TARGETS, build_verified
from witness.contract_bind import check_contract_binding
from witness.dafny_runner import verify_dafny_text
from witness.sanity_gate import check_anti_cheat, run_dafny_audit, run_dafny_audit_text
from witness.spec_ir import SpecIR, lower_spec_ir_to_dafny
from witness.verifier import verify as dafny_verify

if TYPE_CHECKING:
    from witness.lock import LockedSpec


class DafnyBackend(ProverBackend):
    """Primary Dafny 4.11 + Z3 4.12 backend with all 7 compiled host targets."""

    def __init__(self, *, dafny_bin: Path | str | None = None) -> None:
        self._dafny_bin = dafny_bin

    def capabilities(self) -> BackendCapabilities:
        return BackendCapabilities(
            name="dafny",
            status="primary",
            supported_build_targets=tuple(SUPPORTED_TARGETS),
            supports_symbolic_critique=True,
            supports_proof_synthesis=True,
            supports_audit_command=True,
            notes="Primary verified backend with all 7 compiled host targets, dafny audit, and Sigstore bundles.",
        )

    def lower_spec(self, ir: SpecIR) -> str:
        return lower_spec_ir_to_dafny(ir)

    def check_trust_gates(
        self,
        source_text: str,
        *,
        source_path: Path | None = None,
        locked_spec: LockedSpec | None = None,
    ) -> tuple[bool, list[str]]:
        errors: list[str] = []

        if locked_spec is not None and locked_spec.backend == "dafny":
            bind = check_contract_binding(source_text, locked_spec)
            if not bind.matched:
                errors.extend(f"SPEC_DRIFT: {v}" for v in bind.violations)

        cheat = check_anti_cheat(source_text, backend="dafny")
        if not cheat.passed:
            errors.extend(cheat.format_errors())

        if source_path is not None:
            audit = run_dafny_audit(source_path, dafny_bin=self._dafny_bin)
        else:
            audit = run_dafny_audit_text(source_text, dafny_bin=self._dafny_bin)
        if not audit.passed:
            errors.extend(audit.format_errors())

        return (not errors, errors)

    def _gate_failure_result(self, gate_errors: list[str]) -> BackendVerifyResult:
        is_drift = any(err.startswith("SPEC_DRIFT: ") for err in gate_errors)
        return BackendVerifyResult(
            passed=False,
            verdict="SPEC_DRIFT" if is_drift else "ERROR",
            exit_code=4 if is_drift else 1,
            raw_output="\n".join(gate_errors),
            trust_gates_passed=False,
            trust_gate_errors=tuple(gate_errors),
        )

    def verify_source(
        self,
        source_text: str,
        *,
        locked_spec: LockedSpec | None = None,
    ) -> BackendVerifyResult:
        ok, gate_errors = self.check_trust_gates(source_text, locked_spec=locked_spec)
        if not ok:
            return self._gate_failure_result(gate_errors)

        res = verify_dafny_text(source_text, dafny_bin=self._dafny_bin, filename="candidate.dfy")
        passed = res.returncode == 0 and not res.timed_out
        verdict = "VERIFIED" if passed else ("ERROR" if res.timed_out else "FAILED")
        return BackendVerifyResult(
            passed=passed,
            verdict=verdict,
            exit_code=res.returncode if not res.timed_out else 3,
            raw_output=res.combined,
            timed_out=res.timed_out,
            trust_gates_passed=True,
        )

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
            return self._gate_failure_result(gate_errors)

        res = dafny_verify(path, dafny_bin=self._dafny_bin)
        passed = res.passed and not res.timed_out
        verdict = "VERIFIED" if passed else ("ERROR" if res.timed_out else "FAILED")
        return BackendVerifyResult(
            passed=passed,
            verdict=verdict,
            exit_code=res.exit_code if not res.timed_out else 3,
            raw_output=res.raw_output,
            timed_out=res.timed_out,
            trust_gates_passed=True,
        )

    def build_target(
        self,
        source_path: Path | str,
        *,
        target: str,
        out_dir: Path | str,
        **kwargs: Any,
    ) -> Any:
        self.ensure_target_supported(target)
        return build_verified(Path(source_path), target=target, out_dir=Path(out_dir), **kwargs)
