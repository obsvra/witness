"""Stage [1] syntax-validation gate: catches malformed Dafny in a drafted
spec before it ever reaches a human (stage 3) or the adversarial critique
(stage 2).

Motivated by real data, not a hypothetical: probing free OpenRouter models
as stage 2 candidates turned up a consistent pattern where forced
tool-calling worked cleanly but the actual Dafny content didn't parse --
a different specific mistake every time (undefined builtins like sum()/
max()/min(), `.Length` on a seq, `=>` instead of `==>`, an invented
`.filter()` method). Even a 550B model failed this. Of five models
tested, only Claude produced genuinely valid syntax. Not a rare edge
case to design around later -- the median outcome.

Distinguishes "expected" errors (a stub body can never satisfy real
postconditions, and its unassigned out-parameter triggers a
definite-assignment error) from genuine syntax/resolution problems --
confirmed empirically what Dafny's expected-failure message text looks
like (see tests/test_syntax_gate.py) before hardcoding it here, not
guessed.
"""

from __future__ import annotations

import os
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from witness.dafny_runner import DEFAULT_DAFNY_PATH, default_dafny_timeout, resolve_dafny_bin, run_dafny
from witness.draft import DraftSpec, draft_spec
from witness.sanity_gate import (
    AntiCheatViolation,
    NonVacuityResult,
    check_anti_cheat,
    check_non_vacuity,
    classify_dafny_diagnostics,
    run_dafny_audit,
)

DEFAULT_MAX_DRAFT_ATTEMPTS = 3

# Why3 is installed via opam (see why3-toolchain.lock), not a pinned
# release zip like Dafny -- no fixed path to point at, so this resolves
# from PATH by default (requires `eval $(opam env)` to have run in the
# calling shell), overridable via WITNESS_WHY3_PATH same as Dafny's env
# var pattern.
DEFAULT_WHY3_PATH = "why3"


@dataclass(frozen=True)
class SyntaxCheckResult:
    passed: bool
    unexpected_errors: list[str] = field(default_factory=list)
    raw_output: str = ""
    anti_cheat_violations: list[AntiCheatViolation] = field(default_factory=list)
    non_vacuity: NonVacuityResult | None = None
    trigger_warnings: list[str] = field(default_factory=list)


def _check_draft_syntax_whyml(spec: DraftSpec, why3_bin: str) -> SyntaxCheckResult:
    """WhyML variant: `why3 prove --type-only` catches both parse and
    resolution errors, and -- unlike Dafny's `verify` -- never attempts
    to discharge `ensures` clauses at this stage, so there's no
    "expected stub failure" text to filter out. Any error here is a
    genuine syntax/type problem, full stop. Confirmed empirically
    (2026-08-25): a real stub (`= any int` body) passes `--type-only`
    silently (exit 0, no output), the same "well-formed but unproven"
    signal Dafny's stub gives via its own distinct marker text.
    """
    with tempfile.TemporaryDirectory() as tmp:
        mlw_path = Path(tmp) / "draft.mlw"
        mlw_path.write_text(spec.to_whyml())
        result = subprocess.run(
            [why3_bin, "prove", "--type-only", str(mlw_path)],
            capture_output=True,
            text=True,
            timeout=default_dafny_timeout(),
        )
        raw_output = result.stdout + result.stderr

    if result.returncode == 0:
        return SyntaxCheckResult(passed=True, raw_output=raw_output)
    clean_err = raw_output.strip().replace(str(mlw_path), "draft.mlw")
    return SyntaxCheckResult(passed=False, unexpected_errors=[clean_err], raw_output=raw_output)


def check_draft_syntax(
    spec: DraftSpec,
    dafny_bin: Path | str | None = None,
    backend: str = "dafny",
    why3_bin: str | None = None,
    *,
    check_vacuity: bool = True,
    strict_vacuity: bool = False,
) -> SyntaxCheckResult:
    """Render `spec` to the target backend's language and run deterministic
    pre-critique sanity gates:
      1. Anti-cheat check (bans `assume`, `{:axiom}`, `requires false`, etc.)
      2. Syntax/type/framing check via the pinned verifier toolchain
      3. Non-vacuity witness check (`lemma NonVacuous()`, Dafny backend)

    NOT a claim that the stub verifies -- the stub body can never do that --
    only that the spec is well-formed, free of cheating constructs, and has
    non-contradictory preconditions.

    `backend`: "dafny" (default, unchanged) or "whyml".
    """
    rendered = spec.to_whyml() if backend == "whyml" else spec.to_dafny()
    anti_cheat = check_anti_cheat(rendered, backend=backend)
    if not anti_cheat.passed:
        return SyntaxCheckResult(
            passed=False,
            unexpected_errors=anti_cheat.format_errors(),
            anti_cheat_violations=anti_cheat.violations,
        )

    if backend == "whyml":
        binary = why3_bin or os.environ.get("WITNESS_WHY3_PATH") or DEFAULT_WHY3_PATH
        return _check_draft_syntax_whyml(spec, binary)

    binary = resolve_dafny_bin(dafny_bin)

    with tempfile.TemporaryDirectory() as tmp:
        dfy_path = Path(tmp) / "draft.dfy"
        dfy_path.write_text(rendered)
        result = run_dafny(
            "verify",
            [str(dfy_path)],
            dafny_bin=binary,
            runner=subprocess.run,
        )
        raw_output = result.combined

        diagnostics = classify_dafny_diagnostics(raw_output, allow_stub_errors=True)
        errors = [
            err.replace(str(dfy_path), "draft.dfy")
            for err in (diagnostics.unexpected_errors + diagnostics.framing_errors)
        ]
        if result.timed_out and not errors:
            errors = [raw_output.strip()]
        if errors:
            return SyntaxCheckResult(
                passed=False,
                unexpected_errors=errors,
                raw_output=raw_output,
                trigger_warnings=diagnostics.trigger_warnings,
            )

        audit = run_dafny_audit(dfy_path, dafny_bin=binary, runner=subprocess.run)
        if not audit.passed:
            return SyntaxCheckResult(
                passed=False,
                unexpected_errors=audit.format_errors(),
                raw_output=raw_output,
                anti_cheat_violations=audit.violations,
                trigger_warnings=diagnostics.trigger_warnings,
            )

    non_vacuity: NonVacuityResult | None = None
    if check_vacuity:
        non_vacuity = check_non_vacuity(spec, dafny_bin=binary, strict=strict_vacuity)
        if not non_vacuity.passed:
            return SyntaxCheckResult(
                passed=False,
                unexpected_errors=[f"Non-vacuity check failed ({non_vacuity.status}): {non_vacuity.detail}"],
                raw_output=raw_output + "\n" + non_vacuity.raw_output,
                non_vacuity=non_vacuity,
                trigger_warnings=diagnostics.trigger_warnings,
            )

    return SyntaxCheckResult(
        passed=True,
        unexpected_errors=[],
        raw_output=raw_output,
        non_vacuity=non_vacuity,
        trigger_warnings=diagnostics.trigger_warnings,
    )


def draft_and_check(
    requirement: str,
    max_attempts: int = DEFAULT_MAX_DRAFT_ATTEMPTS,
    model: str | None = None,
    client: Any = None,
    dafny_bin: Path | str | None = None,
    backend: str = "dafny",
    why3_bin: str | None = None,
    provider: str | None = None,
    check_vacuity: bool = True,
    strict_vacuity: bool = False,
) -> tuple[DraftSpec, SyntaxCheckResult]:
    """Draft -> sanity/syntax-check -> feed the real gate error back -> redraft,
    up to max_attempts. Mirrors stage [6]'s retry-with-feedback pattern
    (witness/implement.py) -- catches syntax/resolution slips, framing errors,
    anti-cheat violations, and contradictory preconditions before stage [2].
    """
    previous_attempt: str | None = None
    previous_error: str | None = None
    spec: DraftSpec | None = None
    result: SyntaxCheckResult | None = None

    for _ in range(max_attempts):
        spec = draft_spec(
            requirement,
            model=model,
            client=client,
            previous_attempt=previous_attempt,
            previous_error=previous_error,
            backend=backend,
            provider=provider,
        )
        result = check_draft_syntax(
            spec,
            dafny_bin=dafny_bin,
            backend=backend,
            why3_bin=why3_bin,
            check_vacuity=check_vacuity,
            strict_vacuity=strict_vacuity,
        )
        if result.passed:
            return spec, result
        previous_attempt = spec.to_whyml() if backend == "whyml" else spec.to_dafny()
        previous_error = "\n".join(result.unexpected_errors)

    return spec, result
