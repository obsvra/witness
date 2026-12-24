"""Incremental multi-function repository verifier (`witness verify --all`, Track 1).

Combines:
  - `witness.manifest` (`witness.toml` or auto-discovered `src/*.dfy` + `specs/*.locked.json`)
  - `witness.depgraph` (transitive dependency invalidation)
  - 4-part content-addressed caching `(spec_hash, impl_hash, dep_hash, toolchain_hash)`
    with atomic persistence and human-readable change attribution (`unchanged`,
    `initial`, `spec`, `impl`, `dep:<Name>`, `toolchain`)
  - Topological verification ordering (dependencies verified before dependents)
  - PR-ready Markdown and JSON reporting with the standard `0/1/2` CI exit-code contract.

Soundness vs. incrementality rule for dependencies:
  - If a function `A` directly `include`s `B.dfy` (so Dafny reads `B`'s helper
    function bodies and contracts from `B.dfy`), `A`'s `dep_hash` incorporates
    `B`'s `impl_hash` + `spec_hash` (so any edit to `B.dfy` invalidates `A`).
  - If `A` declares `depends_on = ["B"]` WITHOUT including `B.dfy` directly and
    `B` has a separate locked spec, `A`'s `dep_hash` tracks `B`'s `spec_hash`
    (so an implementation-only refactor of `B` that preserves its locked spec
    does NOT unnecessarily re-verify `A`).
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable

from witness.cache import (
    DEFAULT_CACHE_DIR,
    UNKNOWN_RETRY_BUDGET,
    CacheEntry,
    compute_hashes,
    find_near_hit,
    load as load_cache_entry,
    store as store_cache_entry,
)
from witness.contract_bind import check_contract_binding
from witness.depgraph import stale_dependents
from witness.fuzz import fuzz, fuzz_against_spec, load_fuzz_spec, spec_path_for
from witness.lock import draft_spec_from_locked, load_locked_spec
from witness.manifest import FunctionEntry, RepoManifest, detect_dafny_includes_recursive
from witness.verifier import VerifyResult, verify as run_dafny_verify

logger = logging.getLogger(__name__)

_STATE_FILENAME = "repo-state.json"


@dataclass(frozen=True)
class FunctionVerifyReport:
    name: str
    impl_path: str
    spec_path: str | None
    verdict: str  # "VERIFIED" | "REFUTED" | "UNKNOWN"
    from_cache: bool
    change_reasons: list[str] = field(default_factory=list)
    elapsed_seconds: float = 0.0
    detail: str | None = None
    tier1_rechecked: bool = False
    rechecked_from_toolchain: str | None = None


@dataclass(frozen=True)
class RepoVerifyReport:
    total: int
    verified_count: int
    refuted_count: int
    unknown_count: int
    cached_count: int
    fresh_count: int
    exit_code: int  # 0=all VERIFIED, 1=any REFUTED, 2=any UNKNOWN, 4=any SPEC_DRIFT
    elapsed_seconds: float
    functions: list[FunctionVerifyReport] = field(default_factory=list)
    spec_drift_count: int = 0


def topological_order(functions: list[FunctionEntry]) -> list[FunctionEntry]:
    """Order functions so dependencies appear before dependents (cycle-safe)."""
    by_name = {fn.name: fn for fn in functions}
    visited: set[str] = set()
    in_stack: set[str] = set()
    ordered: list[FunctionEntry] = []

    def visit(name: str) -> None:
        if name in visited or name in in_stack:
            return
        fn = by_name.get(name)
        if fn is None:
            return
        in_stack.add(name)
        for dep in fn.depends_on:
            visit(dep)
        in_stack.discard(name)
        visited.add(name)
        ordered.append(fn)

    for fn in functions:
        visit(fn.name)
    return ordered


def _load_repo_state(cache_dir: Path) -> dict[str, dict]:
    state_path = cache_dir / _STATE_FILENAME
    if not state_path.exists():
        return {}
    try:
        data = json.loads(state_path.read_text())
        return data if isinstance(data, dict) else {}
    except (json.JSONDecodeError, OSError):
        return {}


def _save_repo_state(cache_dir: Path, state: dict[str, dict]) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    target = cache_dir / _STATE_FILENAME
    payload = json.dumps(state, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=cache_dir, prefix=".repo-state.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(payload)
            f.flush()
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _compute_dep_fingerprint(
    fn: FunctionEntry,
    base_hashes: dict[str, tuple[str, str, str]],
    by_name: dict[str, FunctionEntry],
) -> tuple[str, dict[str, str]]:
    """Compute a deterministic hash covering all transitive dependencies of `fn`.

    Returns `(dep_hash, {dep_name: effective_dep_hash})` for change attribution.
    """
    included_resolved = {p.resolve() for p in fn.included_files}
    per_dep: dict[str, str] = {}

    # Collect transitive dependencies via BFS.
    queue = list(fn.depends_on)
    seen: set[str] = set()
    while queue:
        dep_name = queue.pop(0)
        if dep_name in seen or dep_name == fn.name:
            continue
        seen.add(dep_name)
        dep_fn = by_name.get(dep_name)
        if dep_fn is None or dep_name not in base_hashes:
            continue
        dep_spec_h, dep_impl_h, _ = base_hashes[dep_name]
        # If `fn` directly includes `dep_fn.impl_path`, or `dep_fn` has no
        # separate locked spec, hash both spec and impl; otherwise hash only
        # the callee's locked contract (`spec_hash`) for modular incrementality.
        if dep_fn.impl_path.resolve() in included_resolved or dep_fn.spec_path is None:
            per_dep[dep_name] = f"{dep_spec_h}:{dep_impl_h}"
        else:
            per_dep[dep_name] = dep_spec_h
        for nested in dep_fn.depends_on:
            if nested not in seen:
                queue.append(nested)

    # Also hash any directly OR transitively included `.dfy` files that aren't registered as
    # standalone functions in the manifest (e.g., shared helper modules).
    all_includes = {p.resolve() for p in detect_dafny_includes_recursive(fn.impl_path)} | included_resolved
    registered_paths = {f.impl_path.resolve() for f in by_name.values()}
    for inc in sorted(all_includes):
        if inc not in registered_paths and inc.exists():
            inc_hash = hashlib.sha256(inc.read_bytes()).hexdigest()[:16]
            per_dep[f"include:{inc.name}"] = inc_hash

    if not per_dep:
        return "none", {}
    canonical = "|".join(f"{k}={per_dep[k]}" for k in sorted(per_dep))
    return hashlib.sha256(canonical.encode()).hexdigest()[:16], per_dep


def _attribute_changes(
    fn_name: str,
    spec_hash: str,
    impl_hash: str,
    toolchain_hash: str,
    per_dep: dict[str, str],
    prev_state: dict[str, dict],
    transitively_stale: set[str],
    directly_changed: set[str],
    deps_of_fn: list[str],
) -> list[str]:
    prev = prev_state.get(fn_name)
    if prev is None:
        return ["initial"]
    reasons: list[str] = []
    if prev.get("spec_hash") != spec_hash:
        reasons.append("spec")
    if prev.get("impl_hash") != impl_hash:
        reasons.append("impl")
    if prev.get("toolchain_hash") != toolchain_hash:
        reasons.append("toolchain")

    prev_deps = prev.get("per_dep") or {}
    changed_deps = [k for k, v in sorted(per_dep.items()) if prev_deps.get(k) != v]
    for dep_name in changed_deps:
        reasons.append(f"dep:{dep_name}")
    if not changed_deps and fn_name in transitively_stale:
        culprits = [d for d in deps_of_fn if d in directly_changed]
        reasons.append(f"dep:{','.join(culprits)}" if culprits else "dep")

    return reasons or ["cache_miss"]


def verify_repo(
    manifest: RepoManifest,
    *,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    verifier_fn: Callable[[Path], VerifyResult] | None = None,
    dafny_bin: Path | str | None = None,
) -> RepoVerifyReport:
    """Incrementally verify every function in `manifest` in topological order."""
    t_start = time.monotonic()
    ordered = topological_order(manifest.functions)
    by_name = {fn.name: fn for fn in ordered}
    prev_state = _load_repo_state(cache_dir)

    # 1. Compute base `(spec_hash, impl_hash, toolchain_hash)` for every function.
    base_hashes: dict[str, tuple[str, str, str]] = {}
    directly_changed: set[str] = set()
    for fn in ordered:
        s_h, i_h, t_h = compute_hashes(
            fn.impl_path,
            spec_path=fn.spec_path,
            lock_path=manifest.toolchain_lock,
            dafny_bin=dafny_bin,
        )
        base_hashes[fn.name] = (s_h, i_h, t_h)
        prev = prev_state.get(fn.name)
        if prev is None or prev.get("spec_hash") != s_h or prev.get("impl_hash") != i_h or prev.get("toolchain_hash") != t_h:
            directly_changed.add(fn.name)

    # 2. Compute transitive dependents via `witness.depgraph`.
    dep_map = manifest.dependency_map()
    transitively_stale: set[str] = set()
    for changed_name in directly_changed:
        transitively_stale.update(stale_dependents(changed_name, dep_map))

    run_verify = verifier_fn or (lambda p: run_dafny_verify(p, dafny_bin=dafny_bin))
    reports: list[FunctionVerifyReport] = []
    new_state = dict(prev_state)

    for fn in ordered:
        fn_t0 = time.monotonic()
        s_h, i_h, t_h = base_hashes[fn.name]
        dep_hash, per_dep = _compute_dep_fingerprint(fn, base_hashes, by_name)

        if fn.spec_path is not None and fn.spec_path.exists():
            locked = load_locked_spec(fn.spec_path)
            bind = check_contract_binding(fn.impl_path.read_text(encoding="utf-8"), locked)
            if not bind.matched:
                drift_detail = "Contract drift against locked spec: " + "; ".join(bind.violations)
                reports.append(
                    FunctionVerifyReport(
                        name=fn.name,
                        impl_path=_rel_display(fn.impl_path, manifest.root),
                        spec_path=_rel_display(fn.spec_path, manifest.root),
                        verdict="SPEC_DRIFT",
                        from_cache=False,
                        change_reasons=["spec_drift"],
                        elapsed_seconds=round(time.monotonic() - fn_t0, 3),
                        detail=drift_detail,
                    )
                )
                continue

        cache_key = hashlib.sha256(f"{s_h}|{i_h}|{dep_hash}|{t_h}".encode()).hexdigest()[:16]

        cached = load_cache_entry(cache_dir, cache_key)
        is_hit = False
        if cached and cached.verdict in ("VERIFIED", "REFUTED"):
            is_hit = True
        elif cached and cached.verdict == "UNKNOWN" and cached.retries_used >= UNKNOWN_RETRY_BUDGET:
            is_hit = True

        if is_hit and cached is not None:
            detail = _entry_detail(fn.name, cached)
            reports.append(
                FunctionVerifyReport(
                    name=fn.name,
                    impl_path=_rel_display(fn.impl_path, manifest.root),
                    spec_path=_rel_display(fn.spec_path, manifest.root) if fn.spec_path else None,
                    verdict=cached.verdict,
                    from_cache=True,
                    change_reasons=["unchanged"],
                    elapsed_seconds=round(time.monotonic() - fn_t0, 3),
                    detail=detail,
                )
            )
            new_state[fn.name] = {
                "spec_hash": s_h,
                "impl_hash": i_h,
                "dep_hash": dep_hash,
                "toolchain_hash": t_h,
                "per_dep": per_dep,
                "verdict": cached.verdict,
            }
            continue

        reasons = _attribute_changes(
            fn.name,
            s_h,
            i_h,
            t_h,
            per_dep,
            prev_state,
            transitively_stale,
            directly_changed,
            fn.depends_on,
        )

        prev_fn = prev_state.get(fn.name)
        near_hit = find_near_hit(cache_dir, s_h, i_h)
        can_tier1 = reasons == ["toolchain"] and (
            (prev_fn is not None and prev_fn.get("verdict") == "VERIFIED")
            or near_hit is not None
        )
        tier1_rechecked = False
        rechecked_from: str | None = None

        verify_res = run_verify(fn.impl_path)
        if verify_res.passed:
            if can_tier1:
                tier1_rechecked = True
                rechecked_from = (
                    (prev_fn.get("toolchain_hash") if isinstance(prev_fn, dict) else None)
                    or (near_hit.toolchain_hash if near_hit is not None else None)
                )
            entry = CacheEntry(
                verdict="VERIFIED",
                spec_hash=s_h,
                impl_hash=i_h,
                toolchain_hash=t_h,
                rechecked_from_toolchain=rechecked_from,
            )
        elif getattr(verify_res, "timed_out", False):
            retries_used = (cached.retries_used + 1) if cached else 0
            entry = CacheEntry(
                verdict="UNKNOWN",
                trials_run=0,
                retries_used=retries_used,
                spec_hash=s_h,
                impl_hash=i_h,
                toolchain_hash=t_h,
            )
        else:
            fuzz_res = _disambiguate_failure(fn, dafny_bin=dafny_bin)
            if fuzz_res is not None and fuzz_res.verdict == "REFUTED":
                entry = CacheEntry(
                    verdict="REFUTED",
                    witness_input=list(fuzz_res.witness_input),
                    witness_output=fuzz_res.witness_output,
                    failed_check=fuzz_res.failed_check,
                    spec_hash=s_h,
                    impl_hash=i_h,
                    toolchain_hash=t_h,
                )
            else:
                retries_used = (cached.retries_used + 1) if cached else 0
                trials = fuzz_res.trials_run if fuzz_res is not None else 0
                entry = CacheEntry(
                    verdict="UNKNOWN",
                    trials_run=trials,
                    retries_used=retries_used,
                    spec_hash=s_h,
                    impl_hash=i_h,
                    toolchain_hash=t_h,
                )

        store_cache_entry(cache_dir, cache_key, entry)
        new_state[fn.name] = {
            "spec_hash": s_h,
            "impl_hash": i_h,
            "dep_hash": dep_hash,
            "toolchain_hash": t_h,
            "per_dep": per_dep,
            "verdict": entry.verdict,
        }
        reports.append(
            FunctionVerifyReport(
                name=fn.name,
                impl_path=_rel_display(fn.impl_path, manifest.root),
                spec_path=_rel_display(fn.spec_path, manifest.root) if fn.spec_path else None,
                verdict=entry.verdict,
                from_cache=False,
                change_reasons=reasons,
                elapsed_seconds=round(time.monotonic() - fn_t0, 3),
                detail=_entry_detail(fn.name, entry),
                tier1_rechecked=tier1_rechecked,
                rechecked_from_toolchain=rechecked_from,
            )
        )

    _save_repo_state(cache_dir, new_state)

    verified_count = sum(1 for r in reports if r.verdict == "VERIFIED")
    refuted_count = sum(1 for r in reports if r.verdict == "REFUTED")
    spec_drift_count = sum(1 for r in reports if r.verdict == "SPEC_DRIFT")
    unknown_count = sum(1 for r in reports if r.verdict == "UNKNOWN")
    cached_count = sum(1 for r in reports if r.from_cache)
    fresh_count = len(reports) - cached_count

    if refuted_count > 0:
        exit_code = 1
    elif spec_drift_count > 0:
        exit_code = 4
    elif unknown_count > 0:
        exit_code = 2
    else:
        exit_code = 0

    return RepoVerifyReport(
        total=len(reports),
        verified_count=verified_count,
        refuted_count=refuted_count,
        unknown_count=unknown_count,
        cached_count=cached_count,
        fresh_count=fresh_count,
        exit_code=exit_code,
        elapsed_seconds=round(time.monotonic() - t_start, 3),
        functions=reports,
        spec_drift_count=spec_drift_count,
    )


def _disambiguate_failure(fn: FunctionEntry, *, dafny_bin: Path | str | None = None):
    if fn.spec_path is not None and fn.spec_path.exists():
        try:
            locked_draft = draft_spec_from_locked(load_locked_spec(fn.spec_path))
            if locked_draft is not None:
                return fuzz_against_spec(fn.impl_path, locked_draft, dafny_bin=dafny_bin)
        except Exception as exc:
            logger.warning("Spec-derived fuzzing failed for %s (%s): %s", fn.name, fn.impl_path, exc)

    sidecar = spec_path_for(fn.impl_path)
    if sidecar.exists():
        try:
            return fuzz(fn.impl_path, load_fuzz_spec(sidecar))
        except Exception as exc:
            logger.warning("Sidecar fuzzing failed for %s (%s): %s", fn.name, sidecar, exc)
            return None
    return None


def _rel_display(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def _entry_detail(target_name: str, entry: CacheEntry) -> str | None:
    if entry.verdict == "REFUTED" and entry.witness_input is not None:
        args = ", ".join(str(a) for a in entry.witness_input)
        return f"Calling {target_name}({args}) returns {entry.witness_output}, violating '{entry.failed_check}'."
    if entry.verdict == "UNKNOWN":
        return f"Unresolved after {entry.trials_run or 0} fuzz trials (proof gap, not a confirmed bug)."
    return None


def render_text_summary(report: RepoVerifyReport) -> str:
    lines: list[str] = []
    for fn in report.functions:
        src_tag = "cached" if fn.from_cache else f"verified ({', '.join(fn.change_reasons)})"
        lines.append(f"  {fn.verdict:<10} {fn.name:<22} [{src_tag}] {fn.impl_path} ({fn.elapsed_seconds:.2f}s)")
        if fn.detail:
            lines.append(f"             -> {fn.detail}")
    drift_str = f", {report.spec_drift_count} SPEC_DRIFT" if report.spec_drift_count else ""
    lines.append(
        f"\nSummary: {report.verified_count}/{report.total} VERIFIED, "
        f"{report.refuted_count} REFUTED, {report.unknown_count} UNKNOWN{drift_str} "
        f"({report.cached_count} cached, {report.fresh_count} fresh) in {report.elapsed_seconds:.2f}s"
    )
    return "\n".join(lines)


def render_markdown_summary(report: RepoVerifyReport) -> str:
    status_badge = (
        "PASS"
        if report.exit_code == 0
        else ("REFUTED" if report.exit_code == 1 else ("SPEC_DRIFT" if report.exit_code == 4 else "UNKNOWN"))
    )
    lines = [
        f"### Witness Verification Report — **{status_badge}**",
        "",
        f"**{report.verified_count}/{report.total} VERIFIED** · "
        f"{report.refuted_count} REFUTED · {report.unknown_count} UNKNOWN · "
        f"{report.cached_count} cache hit(s), {report.fresh_count} fresh ({report.elapsed_seconds:.2f}s)",
        "",
        "| Function | Verdict | Cache | Reason | Implementation |",
        "|---|---|---|---|---|",
    ]
    for fn in report.functions:
        cache_col = "hit" if fn.from_cache else "miss"
        reason_col = ", ".join(fn.change_reasons)
        lines.append(f"| `{fn.name}` | **{fn.verdict}** | {cache_col} | `{reason_col}` | `{fn.impl_path}` |")

    failures = [fn for fn in report.functions if fn.verdict != "VERIFIED" and fn.detail]
    if failures:
        lines.extend(["", "#### Findings"])
        for fn in failures:
            lines.append(f"- **`{fn.name}` ({fn.verdict}):** {fn.detail}")

    return "\n".join(lines) + "\n"


def render_json_summary(report: RepoVerifyReport) -> str:
    return json.dumps(asdict(report), indent=2)
