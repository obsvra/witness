"""Parked WhyML/Why3 prover backend enforcing §0 trust gates from day one."""

from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING

from witness.backends.base import BackendCapabilities, BackendVerifyResult, ProverBackend
from witness.sanity_gate import check_anti_cheat, strip_comments_and_strings
from witness.spec_ir import SpecIR, lower_spec_ir_to_whyml
from witness.verifier_whyml import DEFAULT_PROVER, verify as whyml_verify

if TYPE_CHECKING:
    from witness.lock import LockedSpec

_WHYML_REQ_RE = re.compile(r"\brequires\s*\{([^}]*)\}")
_WHYML_ENS_RE = re.compile(r"\bensures\s*\{([^}]*)\}")


def _norm_clause(text: str) -> str:
    return " ".join(text.split())


def _check_whyml_contract_binding(source_text: str, locked_spec: LockedSpec) -> list[str]:
    clean_impl = strip_comments_and_strings(source_text, backend="whyml")
    clean_lock = strip_comments_and_strings(locked_spec.spec_text, backend="whyml")
    violations: list[str] = []

    if re.search(rf"\blet\s+function\s+{re.escape(locked_spec.method_name)}\b", clean_impl) is None:
        violations.append(f"SPEC_DRIFT: Missing locked WhyML function `{locked_spec.method_name}`.")

    lock_reqs = {_norm_clause(m.group(1)) for m in _WHYML_REQ_RE.finditer(clean_lock)}
    impl_reqs = {_norm_clause(m.group(1)) for m in _WHYML_REQ_RE.finditer(clean_impl)}
    if lock_reqs != impl_reqs:
        violations.append(
            f"SPEC_DRIFT: WhyML `requires` clauses drifted (locked={sorted(lock_reqs)}, impl={sorted(impl_reqs)})."
        )

    lock_ens = [_norm_clause(m.group(1)) for m in _WHYML_ENS_RE.finditer(clean_lock)]
    impl_ens = {_norm_clause(m.group(1)) for m in _WHYML_ENS_RE.finditer(clean_impl)}
    missing_ens = [e for e in lock_ens if e not in impl_ens]
    if missing_ens:
        violations.append(f"SPEC_DRIFT: Missing/weakened WhyML `ensures` clause(s): {missing_ens}")

    return violations


class WhyMLBackend(ProverBackend):
    """Parked Why3 + Alt-Ergo backend (DESIGN.md §1.1) with §0 anti-cheat gates."""

    def __init__(
        self,
        *,
        why3_bin: str | None = None,
        prover: str = DEFAULT_PROVER,
        timelimit: float | None = None,
    ) -> None:
        self._why3_bin = why3_bin
        self._prover = prover
        self._timelimit = timelimit

    def capabilities(self) -> BackendCapabilities:
        return BackendCapabilities(
            name="whyml",
            status="parked",
            supported_build_targets=(),
            supports_symbolic_critique=False,
            supports_proof_synthesis=False,
            supports_audit_command=False,
            notes="Parked per DESIGN.md §1.1; Why3 prover + Alt-Ergo supported with §0 anti-cheat gates enforced.",
        )

    def lower_spec(self, ir: SpecIR) -> str:
        return lower_spec_ir_to_whyml(ir)

    def check_trust_gates(
        self,
        source_text: str,
        *,
        source_path: Path | None = None,
        locked_spec: LockedSpec | None = None,
    ) -> tuple[bool, list[str]]:
        del source_path
        errors: list[str] = []

        if locked_spec is not None and locked_spec.backend == "whyml":
            errors.extend(_check_whyml_contract_binding(source_text, locked_spec))

        cheat = check_anti_cheat(source_text, backend="whyml")
        if not cheat.passed:
            errors.extend(cheat.format_errors())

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
        with tempfile.TemporaryDirectory(prefix="witness_whyml_") as tmp:
            mlw_path = Path(tmp) / "candidate.mlw"
            mlw_path.write_text(source_text, encoding="utf-8")
            return self.verify_file(mlw_path, locked_spec=locked_spec)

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

        res = whyml_verify(path, why3_bin=self._why3_bin, prover=self._prover, timelimit=self._timelimit)
        if res.passed:
            verdict = "VERIFIED"
        elif res.exit_code == 3:
            verdict = "ERROR"
        else:
            verdict = "FAILED"
        return BackendVerifyResult(
            passed=res.passed,
            verdict=verdict,
            exit_code=res.exit_code,
            raw_output=res.raw_output,
            trust_gates_passed=True,
        )
