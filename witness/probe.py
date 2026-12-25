"""Subprocess-isolated live probe sandbox for Phase C (`POST /api/review/probe`).

Allows stakeholders (in `/review` or Studio) to test custom concrete inputs —
and optionally an expected output — against the active draft specification
without mutating the session or importing compiled Dafny modules into the
parent server process.

Security:
  - Strict literal parsing rejects any non-literal input (`;`, `{`, `}`,
    `assume`, `assert`, etc.) BEFORE Dafny is ever invoked.
  - All compiled Dafny execution runs inside an isolated child process via
    `run_compiled_checker_subprocess`.
"""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from witness.confirm import check_output_uniqueness
from witness.critique import Finding
from witness.dafny_runner import default_dafny_timeout, resolve_dafny_bin, run_dafny
from witness.draft import DraftSpec
from witness.fuzz import run_compiled_checker_subprocess
from witness.symbolic_critique import parse_dafny_counterexample

_FORBIDDEN_LITERAL_TOKENS = (";", "{", "}", "assume", "assert", "expect", "method ", "function ")
_INT_RE = re.compile(r"^-?\d+$")


@dataclass(frozen=True)
class ProbeResult:
    verdict: str  # ALLOWED_BY_DRAFT | FORBIDDEN_BY_DRAFT | EXCLUDED_BY_PRECONDITION | PRECONDITION_SATISFIED | ERROR
    precondition_holds: bool
    expected_output_allowed: bool | None = None
    sample_output: str | None = None
    output_unique: bool | None = None
    failed_clauses: list[str] = field(default_factory=list)
    plain_summary: str = ""
    inputs: dict[str, str] = field(default_factory=dict)
    expected_output: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "precondition_holds": self.precondition_holds,
            "expected_output_allowed": self.expected_output_allowed,
            "sample_output": self.sample_output,
            "output_unique": self.output_unique,
            "failed_clauses": list(self.failed_clauses),
            "plain_summary": self.plain_summary,
            "inputs": dict(self.inputs),
            "expected_output": self.expected_output,
            "error": self.error,
        }


def _dafny_string_literal(text: str) -> str:
    return json.dumps(str(text))


def _check_safe_raw_string(raw_str: str, label: str) -> None:
    lower = raw_str.lower()
    for tok in _FORBIDDEN_LITERAL_TOKENS:
        if tok in lower:
            raise ValueError(f"Unsafe or non-literal value for {label!r}: contains {tok!r}")


def _parse_and_format_value(raw: Any, dafny_type: str, label: str) -> tuple[Any, str]:
    """Strictly parse a user-supplied literal into `(python_arg, dafny_literal)`."""
    t = dafny_type.strip()

    if isinstance(raw, str):
        _check_safe_raw_string(raw, label)

    if t in ("int", "nat"):
        if isinstance(raw, bool):
            raise ValueError(f"Expected integer literal for {label!r} ({t}), got bool")
        if isinstance(raw, int):
            val = raw
        elif isinstance(raw, str):
            s = raw.strip()
            if not _INT_RE.match(s):
                raise ValueError(f"Expected integer literal for {label!r} ({t}), got {raw!r}")
            val = int(s)
        else:
            raise ValueError(f"Expected integer literal for {label!r} ({t}), got {type(raw).__name__}")
        return val, str(val)

    if t == "bool":
        if isinstance(raw, bool):
            val = raw
        elif isinstance(raw, str):
            s = raw.strip().lower()
            if s == "true":
                val = True
            elif s == "false":
                val = False
            else:
                raise ValueError(f"Expected boolean literal ('true'/'false') for {label!r}, got {raw!r}")
        else:
            raise ValueError(f"Expected boolean literal for {label!r}, got {type(raw).__name__}")
        return val, ("true" if val else "false")

    if t == "string":
        if not isinstance(raw, str):
            raise ValueError(f"Expected string literal for {label!r}, got {type(raw).__name__}")
        return raw, _dafny_string_literal(raw)

    if t.startswith("seq<") and t.endswith(">"):
        inner = t[4:-1].strip()
        if isinstance(raw, list):
            items = raw
        elif isinstance(raw, str):
            try:
                items = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Expected JSON list literal for {label!r} ({t}): {exc}") from exc
            if not isinstance(items, list):
                raise ValueError(f"Expected list literal for {label!r} ({t})")
        else:
            raise ValueError(f"Expected list literal for {label!r} ({t}), got {type(raw).__name__}")
        py_items = []
        dfy_items = []
        for idx, el in enumerate(items):
            py_el, dfy_el = _parse_and_format_value(el, inner, f"{label}[{idx}]")
            py_items.append(py_el)
            dfy_items.append(dfy_el)
        return py_items, "[" + ", ".join(dfy_items) + "]"

    raise ValueError(f"Unsupported probe literal type {dafny_type!r} for {label!r}")


def _widen_type_for_check(dafny_type: str) -> str:
    return "int" if dafny_type.strip() == "nat" else dafny_type.strip()


def _spec_preamble(spec: DraftSpec) -> str:
    blocks: list[str] = []
    for dt in spec.datatypes:
        code = dt.get("dafny_code", "") if isinstance(dt, dict) else ""
        if code and code.strip():
            blocks.append(code.strip())
    for hf in spec.helper_functions:
        code = hf.get("dafny_code", "") if isinstance(hf, dict) else ""
        if code and code.strip():
            blocks.append(code.strip())
    return "\n\n".join(blocks)


def _compile_and_run_checker(
    dafny_source: str,
    method_name: str,
    arg_values: list[Any],
    *,
    binary: Path,
) -> str:
    with tempfile.TemporaryDirectory(prefix="witness_probe_") as tmp:
        tmp_path = Path(tmp)
        dfy_path = tmp_path / "probe.dfy"
        dfy_path.write_text(dafny_source, encoding="utf-8")
        out_dir = tmp_path / "compiled"
        subprocess.run(
            [str(binary), "build", "--no-verify", "--target:py", str(dfy_path), "--output", str(out_dir)],
            capture_output=True,
            text=True,
            check=True,
            timeout=default_dafny_timeout(),
        )
        module_dir = out_dir.parent / f"{out_dir.name}-py"
        return run_compiled_checker_subprocess(module_dir, method_name, arg_values)


def _build_pre_checker_dfy(spec: DraftSpec) -> str:
    params_sig = ", ".join(
        f"{p['name']}: {_widen_type_for_check(p['type'])}"
        for p in spec.parameters
    )
    checks: list[str] = []
    for p in spec.parameters:
        if p["type"].strip() == "nat":
            msg = f"{p['name']} >= 0"
            checks.append(f"  if !({p['name']} >= 0) {{ return {_dafny_string_literal(msg)}; }}")
    for req in spec.requires:
        checks.append(f"  if !({req}) {{ return {_dafny_string_literal(req)}; }}")
    body = "\n".join(checks) + '\n  return "";'
    pre = _spec_preamble(spec)
    return (f"{pre}\n\n" if pre else "") + f"method WitnessProbePre({params_sig}) returns (violated: string)\n{{\n{body}\n}}\n"


def _build_post_checker_dfy(spec: DraftSpec) -> str:
    params_sig = ", ".join(
        [f"{p['name']}: {_widen_type_for_check(p['type'])}" for p in spec.parameters]
        + [f"{spec.return_name}: {_widen_type_for_check(spec.return_type)}"]
    )
    checks: list[str] = []
    if spec.return_type.strip() == "nat":
        msg = f"{spec.return_name} >= 0"
        checks.append(f"  if !({spec.return_name} >= 0) {{ return {_dafny_string_literal(msg)}; }}")
    for ens in spec.ensures:
        checks.append(f"  if !({ens}) {{ return {_dafny_string_literal(ens)}; }}")
    body = "\n".join(checks) + '\n  return "";'
    pre = _spec_preamble(spec)
    return (f"{pre}\n\n" if pre else "") + f"method WitnessProbePost({params_sig}) returns (violated: string)\n{{\n{body}\n}}\n"


def _find_sample_output(
    spec: DraftSpec,
    dfy_input_literals: dict[str, str],
    *,
    binary: Path,
) -> str | None:
    params_list = [f"{p['name']}: {p['type']}" for p in spec.parameters]
    params_list.append(f"{spec.return_name}: {spec.return_type}")
    reqs = [f"  requires {p['name']} == {dfy_input_literals[p['name']]}" for p in spec.parameters]
    reqs.extend(f"  requires {r}" for r in spec.requires)
    reqs.extend(f"  requires {e}" for e in spec.ensures)
    pre = _spec_preamble(spec)
    dfy_src = (
        (f"{pre}\n\n" if pre else "")
        + f"method WitnessProbeWitness({', '.join(params_list)})\n"
        + "\n".join(reqs)
        + "\n{\n  assert false;\n}\n"
    )
    with tempfile.TemporaryDirectory(prefix="witness_probe_wit_") as tmp:
        dfy_path = Path(tmp) / "witness.dfy"
        dfy_path.write_text(dfy_src, encoding="utf-8")
        proc = run_dafny("verify", ["--extract-counterexample", str(dfy_path)], dafny_bin=binary)
        if proc.timed_out:
            return None
        var_types = {p["name"]: p["type"] for p in spec.parameters}
        var_types[spec.return_name] = spec.return_type
        ce = parse_dafny_counterexample(proc.combined, var_types)
        return ce.get(spec.return_name)


def probe_draft_spec(
    spec: DraftSpec,
    inputs: dict[str, Any],
    *,
    expected_output: Any = None,
    dafny_bin: Path | str | None = None,
) -> ProbeResult:
    """Evaluate custom concrete inputs (and optional expected output) against `spec`."""
    if not isinstance(inputs, dict):
        raise ValueError("inputs must be a JSON object mapping parameter names to values")

    missing = [p["name"] for p in spec.parameters if p["name"] not in inputs]
    if missing:
        raise ValueError(f"Missing required parameter(s): {', '.join(missing)}")

    py_args: list[Any] = []
    input_literals: dict[str, str] = {}
    for p in spec.parameters:
        pname, ptype = p["name"], p["type"]
        py_val, dfy_lit = _parse_and_format_value(inputs[pname], ptype, pname)
        py_args.append(py_val)
        input_literals[pname] = dfy_lit

    has_expected = expected_output is not None and not (isinstance(expected_output, str) and not expected_output.strip())
    py_expected: Any = None
    expected_lit: str | None = None
    if has_expected:
        py_expected, expected_lit = _parse_and_format_value(expected_output, spec.return_type, spec.return_name)

    binary = resolve_dafny_bin(dafny_bin)

    # Phase 1: check preconditions (with nat widened to int) in subprocess isolation.
    try:
        pre_violated = _compile_and_run_checker(
            _build_pre_checker_dfy(spec),
            "WitnessProbePre",
            py_args,
            binary=binary,
        )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError) as exc:
        err = exc.stderr.strip() if getattr(exc, "stderr", None) else str(exc)
        return ProbeResult(
            verdict="ERROR",
            precondition_holds=False,
            inputs=input_literals,
            expected_output=expected_lit,
            error=f"Precondition check failed to run: {err}",
            plain_summary="Could not evaluate these inputs against the draft specification.",
        )

    if pre_violated:
        return ProbeResult(
            verdict="EXCLUDED_BY_PRECONDITION",
            precondition_holds=False,
            failed_clauses=[pre_violated],
            inputs=input_literals,
            expected_output=expected_lit,
            plain_summary=f"The current draft excludes these inputs (failed precondition: {pre_violated}).",
        )

    # Phase 2a: check caller-provided expected_output against postconditions.
    if has_expected:
        try:
            post_violated = _compile_and_run_checker(
                _build_post_checker_dfy(spec),
                "WitnessProbePost",
                [*py_args, py_expected],
                binary=binary,
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, RuntimeError) as exc:
            err = exc.stderr.strip() if getattr(exc, "stderr", None) else str(exc)
            return ProbeResult(
                verdict="ERROR",
                precondition_holds=True,
                inputs=input_literals,
                expected_output=expected_lit,
                error=f"Postcondition check failed to run: {err}",
                plain_summary="Could not evaluate the expected output against the draft specification.",
            )
        if not post_violated:
            return ProbeResult(
                verdict="ALLOWED_BY_DRAFT",
                precondition_holds=True,
                expected_output_allowed=True,
                inputs=input_literals,
                expected_output=expected_lit,
                plain_summary=f"The current draft ALLOWS returning {expected_lit} for these inputs.",
            )
        return ProbeResult(
            verdict="FORBIDDEN_BY_DRAFT",
            precondition_holds=True,
            expected_output_allowed=False,
            failed_clauses=[post_violated],
            inputs=input_literals,
            expected_output=expected_lit,
            plain_summary=f"The current draft FORBIDS returning {expected_lit} for these inputs (violates: {post_violated}).",
        )

    # Phase 2b: no expected_output provided — ask Z3 for one valid sample output.
    sample_output = _find_sample_output(spec, input_literals, binary=binary)
    output_unique: bool | None = None
    if sample_output is not None:
        temp_finding = Finding(
            category="B",
            inputs=input_literals,
            output=sample_output,
            spec_justification="probe",
            human_concern="probe",
            gate_passed=True,
        )
        output_unique = check_output_uniqueness(spec, temp_finding, dafny_bin=binary)

    if sample_output is not None:
        verb = "may return" if output_unique is False else "returns"
        summary = f"Inputs are allowed by the draft. Example valid output: {spec.return_name} {verb} {sample_output}."
    else:
        summary = "Inputs satisfy all preconditions of the current draft."
    return ProbeResult(
        verdict="PRECONDITION_SATISFIED",
        precondition_holds=True,
        sample_output=sample_output,
        output_unique=output_unique,
        inputs=input_literals,
        plain_summary=summary,
    )
