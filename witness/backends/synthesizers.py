"""Pluggable Stage [6] proof synthesizers enforcing backend §0 trust gates."""

from __future__ import annotations

from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from witness.backends.base import ProofSynthesisResult, ProofSynthesizer, ProverBackend
from witness.spec_ir import SpecIR, draft_from_spec_ir

if TYPE_CHECKING:
    from witness.lock import LockedSpec

CandidateProposer = Callable[[SpecIR, int, str | None, str | None], str]


class DefaultLLMSynthesizer(ProofSynthesizer):
    """Wraps Witness's built-in Dafny LLM synthesis loop (`witness.implement`)."""

    name = "default"
    supported_backends = ("dafny",)

    def synthesize(
        self,
        ir: SpecIR,
        backend: ProverBackend,
        *,
        max_attempts: int = 5,
        locked_spec: LockedSpec | None = None,
        **kwargs: Any,
    ) -> ProofSynthesisResult:
        caps = backend.capabilities()
        if caps.name not in self.supported_backends:
            raise ValueError(
                f"Synthesizer {self.name!r} does not support backend {caps.name!r}; "
                f"supported backends: {', '.join(self.supported_backends)}"
            )

        from witness.implement import implement_and_verify

        draft = draft_from_spec_ir(ir, target_backend=caps.name)
        res = implement_and_verify(
            draft,
            max_attempts=max_attempts,
            model=kwargs.get("model"),
            client=kwargs.get("client"),
            dafny_bin=kwargs.get("dafny_bin"),
            provider=kwargs.get("provider"),
            thinking_budget=kwargs.get("thinking_budget"),
            cached_content=kwargs.get("cached_content"),
            check_cheat=True,
        )
        if res.success:
            gate_ok, gate_errors = backend.check_trust_gates(res.dfy_text, locked_spec=locked_spec)
            if not gate_ok:
                return ProofSynthesisResult(
                    success=False,
                    source_text=res.dfy_text,
                    attempts=res.attempts,
                    synthesizer_name=self.name,
                    backend_name=caps.name,
                    last_error="\n".join(gate_errors),
                )
        return ProofSynthesisResult(
            success=res.success,
            source_text=res.dfy_text,
            attempts=res.attempts,
            synthesizer_name=self.name,
            backend_name=caps.name,
            last_error=res.last_error,
        )


class CandidateCallbackSynthesizer(ProofSynthesizer):
    """Generic proof-synthesis seam for external engines (DafnyPro, Verus LLM loops, etc.).

    Every candidate returned by `propose_fn` MUST pass `backend.verify_source()`
    (which enforces §0 anti-cheat, audit, and contract binding BEFORE the prover).
    """

    def __init__(
        self,
        propose_fn: CandidateProposer,
        *,
        name: str = "callback",
        supported_backends: tuple[str, ...] = ("dafny", "whyml", "verus"),
    ) -> None:
        self._propose_fn = propose_fn
        self.name = name
        self.supported_backends = supported_backends

    def synthesize(
        self,
        ir: SpecIR,
        backend: ProverBackend,
        *,
        max_attempts: int = 5,
        locked_spec: LockedSpec | None = None,
        **kwargs: Any,
    ) -> ProofSynthesisResult:
        del kwargs
        caps = backend.capabilities()
        if caps.name not in self.supported_backends:
            raise ValueError(
                f"Synthesizer {self.name!r} does not support backend {caps.name!r}; "
                f"supported backends: {', '.join(self.supported_backends)}"
            )

        previous_source: str | None = None
        previous_error: str | None = None
        candidate = ""

        for attempt in range(1, max(1, max_attempts) + 1):
            candidate = self._propose_fn(ir, attempt, previous_source, previous_error)
            result = backend.verify_source(candidate, locked_spec=locked_spec)
            if result.passed and result.trust_gates_passed:
                return ProofSynthesisResult(
                    success=True,
                    source_text=candidate,
                    attempts=attempt,
                    synthesizer_name=self.name,
                    backend_name=caps.name,
                )
            previous_source = candidate
            previous_error = result.raw_output or f"Verification failed with verdict={result.verdict}"

        return ProofSynthesisResult(
            success=False,
            source_text=candidate,
            attempts=max(1, max_attempts),
            synthesizer_name=self.name,
            backend_name=caps.name,
            last_error=previous_error,
        )
