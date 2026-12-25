"""Abstract contracts for pluggable prover and proof-synthesis backends.

Enforces DESIGN.md §0 standing trust rules uniformly across every backend:
- Fail closed on missing binaries, timeouts, parse errors, or audit failures.
- Run anti-cheat, audit command (where supported), and mechanical contract
  binding BEFORE trusting any prover verdict or accepting synthesized proofs.
- Declare staggered `supported_build_targets` honestly per backend (only Dafny
  exposes all 7 compiled targets today; future backends opt in incrementally).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from witness.lock import LockedSpec
    from witness.spec_ir import SpecIR

BackendStatus = Literal["primary", "parked", "experimental"]


class UnsupportedBuildTargetError(ValueError):
    """Raised when a backend does not yet support a requested compiled target."""


@dataclass(frozen=True)
class BackendCapabilities:
    name: str
    status: BackendStatus
    supported_build_targets: tuple[str, ...]
    supports_symbolic_critique: bool
    supports_proof_synthesis: bool
    supports_audit_command: bool
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "supported_build_targets": list(self.supported_build_targets),
            "supports_symbolic_critique": self.supports_symbolic_critique,
            "supports_proof_synthesis": self.supports_proof_synthesis,
            "supports_audit_command": self.supports_audit_command,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class BackendVerifyResult:
    passed: bool
    verdict: str  # "VERIFIED" | "FAILED" | "ERROR" | "SPEC_DRIFT"
    exit_code: int
    raw_output: str
    timed_out: bool = False
    trust_gates_passed: bool = True
    trust_gate_errors: tuple[str, ...] = ()


@dataclass(frozen=True)
class ProofSynthesisResult:
    success: bool
    source_text: str
    attempts: int
    synthesizer_name: str
    backend_name: str
    last_error: str | None = None


class ProverBackend(ABC):
    """Unified prover backend interface enforcing §0 trust checks."""

    @abstractmethod
    def capabilities(self) -> BackendCapabilities:
        """Return honest capability metadata for this prover backend."""

    @abstractmethod
    def lower_spec(self, ir: SpecIR) -> str:
        """Lower a backend-neutral `SpecIR` into this backend's contract text."""

    @abstractmethod
    def check_trust_gates(
        self,
        source_text: str,
        *,
        source_path: Path | None = None,
        locked_spec: LockedSpec | None = None,
    ) -> tuple[bool, list[str]]:
        """Run anti-cheat, audit (if supported), and contract binding checks.

        Returns `(passed, error_messages)`. Contract-drift violations are
        prefixed with `"SPEC_DRIFT: "` so callers can fail closed with exit 4.
        """

    @abstractmethod
    def verify_source(
        self,
        source_text: str,
        *,
        locked_spec: LockedSpec | None = None,
    ) -> BackendVerifyResult:
        """Run §0 trust gates then verify `source_text` against the prover."""

    @abstractmethod
    def verify_file(
        self,
        source_path: Path | str,
        *,
        locked_spec: LockedSpec | None = None,
    ) -> BackendVerifyResult:
        """Run §0 trust gates then verify a file on disk against the prover."""

    def ensure_target_supported(self, target: str) -> None:
        caps = self.capabilities()
        if target not in caps.supported_build_targets:
            supported = ", ".join(caps.supported_build_targets) or "(none yet)"
            raise UnsupportedBuildTargetError(
                f"Backend {caps.name!r} (status={caps.status}) does not support build target "
                f"{target!r}; supported targets: {supported}"
            )

    def build_target(
        self,
        source_path: Path | str,
        *,
        target: str,
        out_dir: Path | str,
        **kwargs: Any,
    ) -> Any:
        """Compile a verified artifact for `target`, enforcing staggered rollout."""
        self.ensure_target_supported(target)
        raise UnsupportedBuildTargetError(
            f"Backend {self.capabilities().name!r} declares target {target!r} "
            "but does not yet implement compilation for it."
        )


class ProofSynthesizer(ABC):
    """Pluggable proof-synthesis seam (Stage [6])."""

    name: str
    supported_backends: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "supported_backends": list(self.supported_backends),
        }

    @abstractmethod
    def synthesize(
        self,
        ir: SpecIR,
        backend: ProverBackend,
        *,
        max_attempts: int = 5,
        locked_spec: LockedSpec | None = None,
        **kwargs: Any,
    ) -> ProofSynthesisResult:
        """Synthesize and verify an implementation against `backend`'s §0 gates."""
