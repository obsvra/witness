"""Roadmap #2: PR spec-diff witness examples (§3.3).

Compares two locked specifications (`specs/<Name>.locked.json` or `DraftSpec`)
— or a working spec against a git ref — and asks Z3 for concrete distinguishing
inputs (and outputs) where old and new contracts behave differently.

Trust rule (§0):
  Every extracted Z3 counterexample is constructively re-verified in Dafny
  (`lemma ConfirmDiff()`) before being marked `constructively_verified=True`.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from witness.dafny_runner import resolve_dafny_bin, run_dafny, verify_dafny_text
from witness.draft import DraftSpec
from witness.lock import LockedSpec, draft_spec_from_locked, load_locked_spec
from witness.symbolic_critique import parse_dafny_counterexample

DEFAULT_DIFF_TIMEOUT_SECONDS = 20.0

SpecLike = Path | LockedSpec | DraftSpec


@dataclass(frozen=True)
class SpecDiffWitness:
    direction: str  # "new_allows" | "old_allows" | "precondition_widened" | "precondition_narrowed"
    inputs: dict[str, str]
    output: str | None
    summary: str
    constructively_verified: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "direction": self.direction,
            "inputs": dict(self.inputs),
            "output": self.output,
            "summary": self.summary,
            "constructively_verified": self.constructively_verified,
        }


@dataclass(frozen=True)
class SpecDiffReport:
    method_name: str
    old_hash: str
    new_hash: str
    equivalent: bool | None
    structural_changes: list[str] = field(default_factory=list)
    witnesses: list[SpecDiffWitness] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "method_name": self.method_name,
            "old_hash": self.old_hash,
            "new_hash": self.new_hash,
            "equivalent": self.equivalent,
            "structural_changes": list(self.structural_changes),
            "witnesses": [w.to_dict() for w in self.witnesses],
            "notes": list(self.notes),
            "elapsed_seconds": round(self.elapsed_seconds, 2),
        }


def _coerce_spec(spec_input: SpecLike) -> tuple[DraftSpec, str]:
    if isinstance(spec_input, DraftSpec):
        rendered = spec_input.to_dafny()
        return spec_input, hashlib.sha256(rendered.encode("utf-8")).hexdigest()
    if isinstance(spec_input, Path):
        locked = load_locked_spec(spec_input)
        ds = draft_spec_from_locked(locked)
        if ds is None:
            raise ValueError(f"Locked spec {spec_input} is missing structured draft_spec")
        return ds, locked.content_hash
    if isinstance(spec_input, LockedSpec):
        ds = draft_spec_from_locked(spec_input)
        if ds is None:
            raise ValueError(f"LockedSpec {spec_input.method_name!r} is missing structured draft_spec")
        return ds, spec_input.content_hash
    raise TypeError(f"Unsupported spec input type: {type(spec_input)!r}")


def _norm_expr(expr: str) -> str:
    return " ".join(expr.split())


def _conjunction(clauses: list[str]) -> str:
    if not clauses:
        return "true"
    return " && ".join(f"({c})" for c in clauses)


def _render_shared_preamble(old_spec: DraftSpec, new_spec: DraftSpec) -> tuple[str, list[str]]:
    """Render shared datatypes & helper functions, preferring `new_spec` on name collision."""
    notes: list[str] = []
    blocks: list[str] = []

    old_dts = {str(dt.get("name")): str(dt.get("dafny_code") or "").strip() for dt in old_spec.datatypes if isinstance(dt, dict)}
    new_dts = {str(dt.get("name")): str(dt.get("dafny_code") or "").strip() for dt in new_spec.datatypes if isinstance(dt, dict)}
    seen_dts: set[str] = set()
    for name, code in new_dts.items():
        if code:
            blocks.append(code)
            seen_dts.add(name)
        if name in old_dts and _norm_expr(old_dts[name]) != _norm_expr(code):
            notes.append(f"Datatype `{name}` definition changed between specs (diff checked under new definition).")
    for name, code in old_dts.items():
        if name not in seen_dts and code:
            blocks.append(code)

    old_fns = {str(fn.get("name")): str(fn.get("dafny_code") or "").strip() for fn in old_spec.helper_functions if isinstance(fn, dict)}
    new_fns = {str(fn.get("name")): str(fn.get("dafny_code") or "").strip() for fn in new_spec.helper_functions if isinstance(fn, dict)}
    seen_fns: set[str] = set()
    for name, code in new_fns.items():
        if code:
            blocks.append(code)
            seen_fns.add(name)
        if name in old_fns and _norm_expr(old_fns[name]) != _norm_expr(code):
            notes.append(f"Helper function `{name}` changed between specs (diff checked under new definition).")
    for name, code in old_fns.items():
        if name not in seen_fns and code:
            blocks.append(code)

    return "\n\n".join(blocks), notes


def _compute_structural_changes(old_spec: DraftSpec, new_spec: DraftSpec) -> list[str]:
    changes: list[str] = []
    if old_spec.method_name != new_spec.method_name:
        changes.append(f"method_name: {old_spec.method_name} -> {new_spec.method_name}")
    old_params = [(p["name"], p["type"]) for p in old_spec.parameters]
    new_params = [(p["name"], p["type"]) for p in new_spec.parameters]
    if old_params != new_params:
        changes.append(f"parameters: {old_params} -> {new_params}")
    if old_spec.return_name != new_spec.return_name or old_spec.return_type != new_spec.return_type:
        changes.append(
            f"return: ({old_spec.return_name}: {old_spec.return_type}) -> "
            f"({new_spec.return_name}: {new_spec.return_type})"
        )

    old_reqs = {_norm_expr(r): r for r in old_spec.requires}
    new_reqs = {_norm_expr(r): r for r in new_spec.requires}
    for k, r in old_reqs.items():
        if k not in new_reqs:
            changes.append(f"- requires {r}")
    for k, r in new_reqs.items():
        if k not in old_reqs:
            changes.append(f"+ requires {r}")

    old_ens = {_norm_expr(e): e for e in old_spec.ensures}
    new_ens = {_norm_expr(e): e for e in new_spec.ensures}
    for k, e in old_ens.items():
        if k not in new_ens:
            changes.append(f"- ensures {e}")
    for k, e in new_ens.items():
        if k not in old_ens:
            changes.append(f"+ ensures {e}")

    return changes


def _default_for_type(dafny_type: str) -> str:
    t = dafny_type.strip()
    if t in ("int", "nat"):
        return "0"
    if t == "bool":
        return "false"
    if t.startswith("seq<"):
        return "[]"
    return "0"


def _confirm_diff_witness(
    preamble: str,
    old_spec: DraftSpec,
    new_spec: DraftSpec,
    direction: str,
    bindings: dict[str, str],
    *,
    dafny_bin: Path,
    timeout: float,
) -> bool:
    """Constructively re-verify extracted witness bindings in Dafny (fail closed)."""
    lines: list[str] = []
    if preamble:
        lines.append(preamble)
        lines.append("")
    lines.append("lemma ConfirmDiff()")
    lines.append("{")
    for p in new_spec.parameters:
        pname = p["name"]
        if pname not in bindings:
            return False
        lines.append(f"  var {pname}: {p['type']} := {bindings[pname]};")

    if direction in ("new_allows", "old_allows"):
        rname = new_spec.return_name
        if rname not in bindings:
            return False
        lines.append(f"  var {rname}: {new_spec.return_type} := {bindings[rname]};")

    if direction == "precondition_widened":
        for r in new_spec.requires:
            lines.append(f"  assert {r};")
        lines.append(f"  assert !({_conjunction(old_spec.requires)});")
    elif direction == "precondition_narrowed":
        for r in old_spec.requires:
            lines.append(f"  assert {r};")
        lines.append(f"  assert !({_conjunction(new_spec.requires)});")
    elif direction == "new_allows":
        for r in old_spec.requires:
            lines.append(f"  assert {r};")
        for r in new_spec.requires:
            lines.append(f"  assert {r};")
        for e in new_spec.ensures:
            lines.append(f"  assert {e};")
        lines.append(f"  assert !({_conjunction(old_spec.ensures)});")
    elif direction == "old_allows":
        for r in old_spec.requires:
            lines.append(f"  assert {r};")
        for r in new_spec.requires:
            lines.append(f"  assert {r};")
        for e in old_spec.ensures:
            lines.append(f"  assert {e};")
        lines.append(f"  assert !({_conjunction(new_spec.ensures)});")
    else:
        return False

    lines.append("}")
    res = verify_dafny_text("\n".join(lines) + "\n", dafny_bin=dafny_bin, timeout=timeout, filename="confirm_diff.dfy")
    return res.returncode == 0 and not res.timed_out


def _witness_summary(direction: str, method_name: str, inputs: dict[str, str], output: str | None) -> str:
    args = ", ".join(f"{k}={v}" for k, v in inputs.items())
    if direction == "precondition_widened":
        return f"New spec now accepts `{method_name}({args})`, which the old spec rejected."
    if direction == "precondition_narrowed":
        return f"New spec now rejects `{method_name}({args})`, which the old spec accepted."
    if direction == "new_allows":
        return f"For `{method_name}({args})`, new spec allows `{output}`, which the old spec forbade."
    return f"For `{method_name}({args})`, old spec allowed `{output}`, which the new spec forbids."


def diff_locked_specs(
    old_spec_input: SpecLike,
    new_spec_input: SpecLike,
    *,
    dafny_bin: Path | str | None = None,
    timeout: float = DEFAULT_DIFF_TIMEOUT_SECONDS,
) -> SpecDiffReport:
    """Compare two specs semantically and extract constructively verified Z3 witnesses."""
    t0 = time.monotonic()
    old_spec, old_hash = _coerce_spec(old_spec_input)
    new_spec, new_hash = _coerce_spec(new_spec_input)
    structural = _compute_structural_changes(old_spec, new_spec)

    old_params = [(p["name"], p["type"]) for p in old_spec.parameters]
    new_params = [(p["name"], p["type"]) for p in new_spec.parameters]
    sig_compatible = (
        old_params == new_params
        and old_spec.return_name == new_spec.return_name
        and old_spec.return_type == new_spec.return_type
    )
    if not sig_compatible:
        return SpecDiffReport(
            method_name=new_spec.method_name,
            old_hash=old_hash,
            new_hash=new_hash,
            equivalent=False,
            structural_changes=structural,
            witnesses=[],
            notes=["Method signature changed; semantic witness comparison skipped."],
            elapsed_seconds=time.monotonic() - t0,
        )

    binary = resolve_dafny_bin(dafny_bin)
    preamble, notes = _render_shared_preamble(old_spec, new_spec)

    param_sig = ", ".join(f"{p['name']}: {p['type']}" for p in new_spec.parameters)
    full_sig = ", ".join(
        [*[f"{p['name']}: {p['type']}" for p in new_spec.parameters], f"{new_spec.return_name}: {new_spec.return_type}"]
    )
    param_types = {p["name"]: p["type"] for p in new_spec.parameters}
    full_types = {**param_types, new_spec.return_name: new_spec.return_type}

    checks: list[tuple[str, str, str, dict[str, str]]] = [
        (
            "precondition_widened",
            f"lemma DiffPreWidened({param_sig})"
            + "".join(f"\n  requires {r}" for r in new_spec.requires)
            + f"\n  ensures {_conjunction(old_spec.requires)}\n{{}}",
            "inputs",
            param_types,
        ),
        (
            "precondition_narrowed",
            f"lemma DiffPreNarrowed({param_sig})"
            + "".join(f"\n  requires {r}" for r in old_spec.requires)
            + f"\n  ensures {_conjunction(new_spec.requires)}\n{{}}",
            "inputs",
            param_types,
        ),
        (
            "new_allows",
            f"lemma DiffNewAllows({full_sig})"
            + "".join(f"\n  requires {r}" for r in [*old_spec.requires, *new_spec.requires])
            + "".join(f"\n  requires {e}" for e in new_spec.ensures)
            + f"\n  ensures {_conjunction(old_spec.ensures)}\n{{}}",
            "io",
            full_types,
        ),
        (
            "old_allows",
            f"lemma DiffOldAllows({full_sig})"
            + "".join(f"\n  requires {r}" for r in [*old_spec.requires, *new_spec.requires])
            + "".join(f"\n  requires {e}" for e in old_spec.ensures)
            + f"\n  ensures {_conjunction(new_spec.ensures)}\n{{}}",
            "io",
            full_types,
        ),
    ]

    witnesses: list[SpecDiffWitness] = []
    all_proved = True
    any_inconclusive = False
    for direction, lemma_src, kind, vtypes in checks:
        dfy_text = (f"{preamble}\n\n" if preamble else "") + lemma_src + "\n"
        with tempfile.TemporaryDirectory(prefix="witness_diff_") as tmp:
            dfy_path = Path(tmp) / f"diff_{direction}.dfy"
            dfy_path.write_text(dfy_text, encoding="utf-8")
            res = run_dafny(
                "verify",
                ["--extract-counterexample", str(dfy_path)],
                dafny_bin=binary,
                timeout=timeout,
            )
        if res.timed_out:
            all_proved = False
            any_inconclusive = True
            notes.append(f"`{direction}` check timed out.")
            continue
        if res.returncode == 0:
            continue

        all_proved = False
        combined = res.combined
        if "parse error" in combined.lower() or "resolution error" in combined.lower() or "type error" in combined.lower():
            any_inconclusive = True
            notes.append(f"`{direction}` check could not run cleanly: {combined.strip().splitlines()[0] if combined.strip() else 'Dafny error'}")
            continue

        bindings = parse_dafny_counterexample(combined, vtypes)
        # Fill omitted unconstrained parameters with defaults before constructive verification
        for vname, vtype in vtypes.items():
            if vname not in bindings:
                bindings[vname] = _default_for_type(vtype)

        confirmed = _confirm_diff_witness(
            preamble,
            old_spec,
            new_spec,
            direction,
            bindings,
            dafny_bin=binary,
            timeout=timeout,
        )
        if confirmed:
            inp = {p["name"]: bindings[p["name"]] for p in new_spec.parameters}
            out_val = bindings[new_spec.return_name] if kind == "io" else None
            witnesses.append(
                SpecDiffWitness(
                    direction=direction,
                    inputs=inp,
                    output=out_val,
                    summary=_witness_summary(direction, new_spec.method_name, inp, out_val),
                    constructively_verified=True,
                )
            )
        else:
            any_inconclusive = True
            notes.append(f"`{direction}` failed verification, but Z3 counterexample could not be constructively confirmed.")

    helper_changed = any("changed between specs" in n for n in notes)
    equivalent: bool | None
    if all_proved and not helper_changed:
        equivalent = True
    elif witnesses:
        equivalent = False
    elif any_inconclusive or helper_changed:
        equivalent = None
    else:
        equivalent = False

    return SpecDiffReport(
        method_name=new_spec.method_name,
        old_hash=old_hash,
        new_hash=new_hash,
        equivalent=equivalent,
        structural_changes=structural,
        witnesses=witnesses,
        notes=notes,
        elapsed_seconds=time.monotonic() - t0,
    )


def diff_spec_against_git_ref(
    spec_path: Path,
    git_ref: str = "HEAD",
    *,
    repo_root: Path | None = None,
    dafny_bin: Path | str | None = None,
    timeout: float = DEFAULT_DIFF_TIMEOUT_SECONDS,
) -> SpecDiffReport:
    """Compare `spec_path` against its version at `git_ref`."""
    resolved_spec = Path(spec_path).resolve()
    root = Path(repo_root).resolve() if repo_root is not None else Path.cwd().resolve()
    try:
        rel_posix = resolved_spec.relative_to(root).as_posix()
    except ValueError:
        top = subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            cwd=resolved_spec.parent,
            capture_output=True,
            text=True,
        )
        if top.returncode != 0:
            raise ValueError(f"Could not determine git repo root for {spec_path}")
        root = Path(top.stdout.strip()).resolve()
        rel_posix = resolved_spec.relative_to(root).as_posix()

    proc = subprocess.run(
        ["git", "show", f"{git_ref}:{rel_posix}"],
        cwd=root,
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise ValueError(f"Could not load {git_ref}:{rel_posix}: {proc.stderr.strip() or proc.stdout.strip()}")

    data = json.loads(proc.stdout)
    old_locked = LockedSpec(
        method_name=data["method_name"],
        requirement=data["requirement"],
        backend=data["backend"],
        spec_text=data["spec_text"],
        content_hash=data["content_hash"],
        confirmed_at=data["confirmed_at"],
        finding_count=data["finding_count"],
        depends_on=list(data.get("depends_on", [])),
        draft_spec=data.get("draft_spec"),
        confirmed_by=data.get("confirmed_by"),
        confirmations=list(data.get("confirmations", [])),
    )
    return diff_locked_specs(old_locked, resolved_spec, dafny_bin=dafny_bin, timeout=timeout)


def format_spec_diff_text(report: SpecDiffReport) -> str:
    lines = [
        f"Spec Diff: {report.method_name} ({report.old_hash[:10]} -> {report.new_hash[:10]})",
    ]
    if report.equivalent is True:
        lines.append("Result: SEMANTICALLY EQUIVALENT (no distinguishing examples found)")
    elif report.equivalent is False:
        lines.append(f"Result: BEHAVIOR CHANGED ({len(report.witnesses)} verified witness example(s))")
    else:
        lines.append("Result: INCONCLUSIVE (check notes below)")

    if report.structural_changes:
        lines.append("\nStructural changes:")
        for ch in report.structural_changes:
            lines.append(f"  {ch}")
    if report.witnesses:
        lines.append("\nConcrete distinguishing witnesses (Z3 -> Dafny confirmed):")
        for w in report.witnesses:
            lines.append(f"  - [{w.direction}] {w.summary}")
    if report.notes:
        lines.append("\nNotes:")
        for note in report.notes:
            lines.append(f"  * {note}")
    return "\n".join(lines)


def format_spec_diff_markdown(report: SpecDiffReport) -> str:
    status = (
        "**Semantically Equivalent**"
        if report.equivalent is True
        else (f"**Behavior Changed** ({len(report.witnesses)} verified witness(es))" if report.equivalent is False else "**Inconclusive**")
    )
    lines = [
        f"### Witness Spec Diff: `{report.method_name}`",
        "",
        f"- **Hashes:** `{report.old_hash[:10]}` -> `{report.new_hash[:10]}`",
        f"- **Outcome:** {status}",
    ]
    if report.witnesses:
        lines.extend(["", "| Direction | Inputs | Output | Explanation |", "|---|---|---|---|"])
        for w in report.witnesses:
            inp = ", ".join(f"`{k}={v}`" for k, v in w.inputs.items())
            out = f"`{w.output}`" if w.output is not None else "—"
            lines.append(f"| `{w.direction}` | {inp} | {out} | {w.summary} |")
    if report.structural_changes:
        lines.extend(["", "```diff", *report.structural_changes, "```"])
    if report.notes:
        lines.extend(["", *[f"> Note: {n}" for n in report.notes]])
    return "\n".join(lines)
