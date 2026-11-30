"""Cross-model evaluation and regression benchmark harness for Witness (Unit 4)."""

from evals.agy_client import AgyCLIClient, AgyCallRecord, check_sweep_quota_guard, parse_agy_json_output
from evals.corpus import AmbiguityTrap, CORPUS, EvalCase, OracleSpec, get_cases

__all__ = [
    "AgyCLIClient",
    "AgyCallRecord",
    "AmbiguityTrap",
    "CORPUS",
    "EvalCase",
    "OracleSpec",
    "check_sweep_quota_guard",
    "get_cases",
    "parse_agy_json_output",
]
