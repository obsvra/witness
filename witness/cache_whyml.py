"""Stage [7]'s incremental cache for the WhyML/Why3 track.

Real 3-part key from day one: `(spec_hash, impl_hash, toolchain_hash)`,
computed from the actual separate artifacts this track produces
(`specs/<name>.locked.json`, the real `.mlw` implementation file) --
unlike witness/cache.py's Dafny-side collapse to `(source_hash,
toolchain_hash)`, which was forced by spec and impl sharing one file.
No collapse-then-fix-later debt cycle here since the artifacts are
separate from the start (see DESIGN.md's technical debt ledger for the
Dafny-side version of this same lesson, learned the hard way).

Entries are keyed by method name, not by the combined hash -- a hash
makes a fine lookup key when you only need "is this exact content
still trusted", but change-attribution (which of spec/impl/toolchain
actually changed) needs a STABLE key that survives the content change
you're trying to explain.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path

from witness.depgraph import load_graph, stale_dependents
from witness.fuzz_whyml import WhyMLFuzzSpec, fuzz_whyml
from witness.verifier_whyml import verify

DEFAULT_CACHE_DIR = Path(__file__).resolve().parent.parent / ".witness-cache-whyml"
DEFAULT_TOOLCHAIN_LOCK = Path(__file__).resolve().parent.parent / "why3-toolchain.lock"
DEFAULT_SPECS_DIR = Path(__file__).resolve().parent.parent / "specs"
UNKNOWN_RETRY_BUDGET = 3


@dataclass
class CacheEntry:
    verdict: str  # "VERIFIED", "REFUTED", or "UNKNOWN"
    spec_hash: str
    impl_hash: str
    toolchain_hash: str
    witness_input: list | None = None
    witness_output: object | None = None
    failed_check: str | None = None
    trials_run: int | None = None
    retries_used: int = 0


@dataclass(frozen=True)
class ChangeAttribution:
    spec_changed: bool
    impl_changed: bool
    toolchain_changed: bool

    def reasons(self) -> list[str]:
        out = []
        if self.spec_changed:
            out.append("spec")
        if self.impl_changed:
            out.append("impl")
        if self.toolchain_changed:
            out.append("toolchain")
        return out


def _toolchain_fingerprint(lock_path: Path) -> str:
    with open(lock_path, "rb") as f:
        data = tomllib.load(f)
    return f"{data['why3_version']}+{data['alt_ergo_version']}"


def compute_hashes(spec_path: Path, impl_path: Path, lock_path: Path = DEFAULT_TOOLCHAIN_LOCK) -> tuple[str, str, str]:
    spec_hash = hashlib.sha256(Path(spec_path).read_bytes()).hexdigest()[:16]
    impl_hash = hashlib.sha256(Path(impl_path).read_bytes()).hexdigest()[:16]
    toolchain_hash = hashlib.sha256(_toolchain_fingerprint(lock_path).encode()).hexdigest()[:16]
    return spec_hash, impl_hash, toolchain_hash


def _entry_path(cache_dir: Path, method_name: str) -> Path:
    return cache_dir / f"{method_name}.json"


def load(cache_dir: Path, method_name: str) -> CacheEntry | None:
    path = _entry_path(cache_dir, method_name)
    if not path.exists():
        return None
    return CacheEntry(**json.loads(path.read_text()))


def store(cache_dir: Path, method_name: str, entry: CacheEntry) -> None:
    """Atomically persist `entry` via temp-file + `os.replace`."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    target = _entry_path(cache_dir, method_name)
    payload = json.dumps(asdict(entry), indent=2)
    fd, tmp_name = tempfile.mkstemp(dir=cache_dir, prefix=f".{method_name}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(payload)
            f.flush()
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def invalidate(cache_dir: Path, method_name: str) -> None:
    """Drop a cached entry so the next get_or_verify() re-derives it --
    the mechanism stale_dependents propagation uses; simplest correct
    behavior rather than inventing a new "stale-but-not-rechecked" state."""
    path = _entry_path(cache_dir, method_name)
    if path.exists():
        path.unlink()


def diff_previous(cached: CacheEntry | None, spec_hash: str, impl_hash: str, toolchain_hash: str) -> ChangeAttribution | None:
    """Compare current hashes against a previous entry, if any. Returns
    None if there's no previous entry to compare against (first-ever run
    for this function, not a "changed" case)."""
    if cached is None:
        return None
    return ChangeAttribution(
        spec_changed=cached.spec_hash != spec_hash,
        impl_changed=cached.impl_hash != impl_hash,
        toolchain_changed=cached.toolchain_hash != toolchain_hash,
    )


def get_or_verify(
    method_name: str,
    spec_path: Path,
    impl_path: Path,
    fuzz_spec: WhyMLFuzzSpec,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    lock_path: Path = DEFAULT_TOOLCHAIN_LOCK,
    specs_dir: Path = DEFAULT_SPECS_DIR,
    verify_timelimit: float | None = None,
    fuzz_trials: int = 2000,
) -> tuple[CacheEntry, bool, ChangeAttribution | None]:
    """Returns (entry, was_cache_hit, change_attribution).

    change_attribution is None on a cache hit or a first-ever run;
    otherwise names which of spec/impl/toolchain changed since the last
    entry for this function -- the "system for tracking", not just
    caching.
    """
    spec_hash, impl_hash, toolchain_hash = compute_hashes(spec_path, impl_path, lock_path)
    cached = load(cache_dir, method_name)
    attribution = diff_previous(cached, spec_hash, impl_hash, toolchain_hash)

    unchanged = cached is not None and attribution is not None and not any(
        (attribution.spec_changed, attribution.impl_changed, attribution.toolchain_changed)
    )
    if unchanged and cached.verdict in ("VERIFIED", "REFUTED"):
        return cached, True, None
    if unchanged and cached.verdict == "UNKNOWN" and cached.retries_used >= UNKNOWN_RETRY_BUDGET:
        return cached, True, None

    verify_result = verify(impl_path, timelimit=verify_timelimit)
    if verify_result.passed:
        entry = CacheEntry(verdict="VERIFIED", spec_hash=spec_hash, impl_hash=impl_hash, toolchain_hash=toolchain_hash)
    else:
        fuzz_result = fuzz_whyml(impl_path, fuzz_spec, trials=fuzz_trials)
        if fuzz_result.verdict == "REFUTED":
            entry = CacheEntry(
                verdict="REFUTED",
                spec_hash=spec_hash,
                impl_hash=impl_hash,
                toolchain_hash=toolchain_hash,
                witness_input=list(fuzz_result.witness_input) if fuzz_result.witness_input else None,
                witness_output=fuzz_result.witness_output,
                failed_check=fuzz_result.failed_check,
            )
        else:
            retries_used = (cached.retries_used + 1) if (cached and unchanged) else 0
            entry = CacheEntry(
                verdict="UNKNOWN",
                spec_hash=spec_hash,
                impl_hash=impl_hash,
                toolchain_hash=toolchain_hash,
                trials_run=fuzz_result.trials_run,
                retries_used=retries_used,
            )

    store(cache_dir, method_name, entry)

    # Dependency-graph propagation: anything that declared a dependency
    # on this function needs re-checking too, even though its own hashes
    # didn't change -- framework only, see depgraph.py's module docstring
    # for what's deliberately not yet exercised end-to-end.
    if attribution is not None and any((attribution.spec_changed, attribution.impl_changed)):
        graph = load_graph(specs_dir)
        for dependent in stale_dependents(method_name, graph):
            invalidate(cache_dir, dependent)

    return entry, False, attribution
