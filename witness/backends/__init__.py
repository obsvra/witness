"""Registry for pluggable Witness prover backends and Stage [6] proof synthesizers."""

from __future__ import annotations

from witness.backends.base import (
    BackendCapabilities,
    BackendVerifyResult,
    ProofSynthesisResult,
    ProofSynthesizer,
    ProverBackend,
    UnsupportedBuildTargetError,
)
from witness.backends.dafny import DafnyBackend
from witness.backends.synthesizers import CandidateCallbackSynthesizer, DefaultLLMSynthesizer
from witness.backends.verus import VerusBackend
from witness.backends.whyml import WhyMLBackend

_BACKENDS: dict[str, ProverBackend] = {}
_SYNTHESIZERS: dict[str, ProofSynthesizer] = {}


def register_backend(backend: ProverBackend) -> None:
    name = backend.capabilities().name
    _BACKENDS[name] = backend


def unregister_backend(name: str) -> None:
    _BACKENDS.pop(name, None)


def get_backend(name: str = "dafny") -> ProverBackend:
    if name not in _BACKENDS:
        available = ", ".join(sorted(_BACKENDS))
        raise KeyError(f"Unknown prover backend {name!r}; registered backends: {available}")
    return _BACKENDS[name]


def list_backends() -> list[ProverBackend]:
    return [_BACKENDS[k] for k in sorted(_BACKENDS)]


def register_synthesizer(synthesizer: ProofSynthesizer) -> None:
    _SYNTHESIZERS[synthesizer.name] = synthesizer


def unregister_synthesizer(name: str) -> None:
    _SYNTHESIZERS.pop(name, None)


def get_synthesizer(name: str = "default") -> ProofSynthesizer:
    if name not in _SYNTHESIZERS:
        available = ", ".join(sorted(_SYNTHESIZERS))
        raise KeyError(f"Unknown proof synthesizer {name!r}; registered synthesizers: {available}")
    return _SYNTHESIZERS[name]


def list_synthesizers() -> list[ProofSynthesizer]:
    return [_SYNTHESIZERS[k] for k in sorted(_SYNTHESIZERS)]


# Default built-in registrations.
register_backend(DafnyBackend())
register_backend(WhyMLBackend())
register_backend(VerusBackend())
register_synthesizer(DefaultLLMSynthesizer())

__all__ = [
    "BackendCapabilities",
    "BackendVerifyResult",
    "CandidateCallbackSynthesizer",
    "DafnyBackend",
    "DefaultLLMSynthesizer",
    "ProofSynthesisResult",
    "ProofSynthesizer",
    "ProverBackend",
    "UnsupportedBuildTargetError",
    "VerusBackend",
    "WhyMLBackend",
    "get_backend",
    "get_synthesizer",
    "list_backends",
    "list_synthesizers",
    "register_backend",
    "register_synthesizer",
    "unregister_backend",
    "unregister_synthesizer",
]
