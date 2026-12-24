"""Stage [7]'s incremental cache -- see DESIGN.md's cache-invalidation sketch.

Upgraded (Unit 7) to a real 3-part `(spec_hash, impl_hash, toolchain_hash)` key
matching `witness/cache_whyml.py` when a separate locked-spec artifact
(`specs/<Name>.locked.json`) is provided, while staying backward-compatible with
single-file `.dfy` callers (where `spec_hash == impl_hash == hash(dfy)`).

Also uses atomic temp-file-plus-rename (`os.replace`) in `store()` so concurrent
processes writing the same cache key can never produce a torn JSON file.

VERIFIED and REFUTED are trusted indefinitely once cached -- they're
deterministic facts about a fixed (spec, impl, toolchain) triple. UNKNOWN is
NOT: the fuzz harness's random search has no fixed seed in production use, so
a fresh attempt can plausibly find a violation an earlier attempt missed.
UNKNOWN entries get a retry budget instead of permanent trust, per DESIGN.md's
asymmetric-cacheability design.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import tempfile
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path

from witness.contract_bind import check_contract_binding
from witness.dafny_runner import dafny_binary_fingerprint
from witness.fuzz import FuzzResult, fuzz, fuzz_against_spec, load_fuzz_spec, spec_path_for
from witness.lock import draft_spec_from_locked, load_locked_spec
from witness.manifest import detect_dafny_includes_recursive
from witness.verifier import verify

logger = logging.getLogger(__name__)

DEFAULT_CACHE_DIR = Path(__file__).resolve().parent.parent / ".witness-cache"
DEFAULT_TOOLCHAIN_LOCK = Path(__file__).resolve().parent.parent / "witness-toolchain.lock"
UNKNOWN_RETRY_BUDGET = 3


@dataclass
class CacheEntry:
    verdict: str  # "VERIFIED", "REFUTED", or "UNKNOWN"
    witness_input: list | None = None
    witness_output: object | None = None
    failed_check: str | None = None
    trials_run: int | None = None
    retries_used: int = 0
    spec_hash: str | None = None
    impl_hash: str | None = None
    toolchain_hash: str | None = None
    rechecked_from_toolchain: str | None = None


@dataclass(frozen=True)
class RecheckResult:
    """Outcome of a Tier-1 fast-recheck attempt after a toolchain change."""

    passed: bool
    entry: CacheEntry
    previous_toolchain_hash: str


def _toolchain_fingerprint(lock_path: Path, dafny_bin: Path | str | None = None) -> str:
    lp = Path(lock_path)
    if lp.exists():
        with open(lp, "rb") as f:
            data = tomllib.load(f)
        base = f"{data['dafny_version']}+{data['z3_version']}"
    else:
        base = "no-lock"
    return f"{base}+{dafny_binary_fingerprint(dafny_bin)}"


def compute_hashes(
    dfy_path: Path,
    spec_path: Path | None = None,
    lock_path: Path = DEFAULT_TOOLCHAIN_LOCK,
    dafny_bin: Path | str | None = None,
) -> tuple[str, str, str]:
    """Compute `(spec_hash, impl_hash, toolchain_hash)` independently.

    When `spec_path` (e.g. `specs/<Name>.locked.json`) is given, spec and
    implementation are hashed separately so a spec-only or impl-only edit is
    distinguishable. Transitive local `include "..."` files are folded into
    `impl_hash`. When omitted, falls back to hashing `impl` for both.
    """
    impl_hasher = hashlib.sha256()
    impl_hasher.update(Path(dfy_path).read_bytes())
    for inc in detect_dafny_includes_recursive(Path(dfy_path)):
        if inc.exists():
            impl_hasher.update(b"\n--include:")
            impl_hasher.update(str(inc).encode("utf-8"))
            impl_hasher.update(b"\n")
            impl_hasher.update(inc.read_bytes())
        else:
            impl_hasher.update(b"\n--missing-include:")
            impl_hasher.update(str(inc).encode("utf-8"))
    impl_hash = impl_hasher.hexdigest()[:16]
    spec_hash = (
        hashlib.sha256(Path(spec_path).read_bytes()).hexdigest()[:16]
        if spec_path is not None
        else impl_hash
    )
    toolchain_hash = hashlib.sha256(_toolchain_fingerprint(lock_path, dafny_bin=dafny_bin).encode()).hexdigest()[:16]
    return spec_hash, impl_hash, toolchain_hash


def compute_key(
    dfy_path: Path,
    lock_path: Path = DEFAULT_TOOLCHAIN_LOCK,
    spec_path: Path | None = None,
    dafny_bin: Path | str | None = None,
) -> str:
    spec_hash, impl_hash, toolchain_hash = compute_hashes(
        dfy_path, spec_path=spec_path, lock_path=lock_path, dafny_bin=dafny_bin
    )
    return hashlib.sha256(f"{spec_hash}|{impl_hash}|{toolchain_hash}".encode()).hexdigest()[:16]


def _entry_path(cache_dir: Path, key: str) -> Path:
    return cache_dir / f"{key}.json"


def load(cache_dir: Path, key: str) -> CacheEntry | None:
    path = _entry_path(cache_dir, key)
    if not path.exists():
        return None
    data = json.loads(path.read_text())
    known = {f.name for f in CacheEntry.__dataclass_fields__.values()}
    return CacheEntry(**{k: v for k, v in data.items() if k in known})


def find_near_hit(cache_dir: Path, spec_hash: str, impl_hash: str) -> CacheEntry | None:
    """Return an existing ``VERIFIED`` entry sharing ``(spec_hash, impl_hash)`` under a different toolchain."""
    if not cache_dir.exists():
        return None
    known = {f.name for f in CacheEntry.__dataclass_fields__.values()}
    for candidate in sorted(cache_dir.glob("*.json")):
        if candidate.name == "repo-state.json":
            continue
        try:
            data = json.loads(candidate.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(data, dict) or "verdict" not in data:
            continue
        if (
            data.get("spec_hash") == spec_hash
            and data.get("impl_hash") == impl_hash
            and data.get("verdict") == "VERIFIED"
        ):
            return CacheEntry(**{k: v for k, v in data.items() if k in known})
    return None


def recheck_proof_artifact(
    dfy_path: Path,
    cache_dir: Path,
    *,
    spec_path: Path | None = None,
    lock_path: Path = DEFAULT_TOOLCHAIN_LOCK,
    verify_fn=verify,
) -> RecheckResult | None:
    """Tier-1 fast-recheck when only the toolchain hash changed for an already-verified proof.

    Returns ``None`` if no prior ``VERIFIED`` entry matches ``(spec_hash, impl_hash)``
    or if the toolchain hash matches already; otherwise runs ``verify_fn(dfy_path)``
    without invoking any LLM synthesis/repair and returns a ``RecheckResult``.
    """
    spec_hash, impl_hash, toolchain_hash = compute_hashes(
        dfy_path, spec_path=spec_path, lock_path=lock_path
    )
    if spec_path is not None:
        locked = load_locked_spec(spec_path)
        bind = check_contract_binding(Path(dfy_path).read_text(encoding="utf-8"), locked)
        if not bind.matched:
            drift_entry = CacheEntry(
                verdict="SPEC_DRIFT",
                failed_check="; ".join(bind.violations),
                spec_hash=spec_hash,
                impl_hash=impl_hash,
                toolchain_hash=toolchain_hash,
            )
            return RecheckResult(passed=False, entry=drift_entry, previous_toolchain_hash="")
    near = find_near_hit(cache_dir, spec_hash, impl_hash)
    if near is None or near.toolchain_hash == toolchain_hash:
        return None

    prev_tc = near.toolchain_hash or ""
    verify_result = verify_fn(dfy_path)
    if verify_result.passed:
        key = hashlib.sha256(f"{spec_hash}|{impl_hash}|{toolchain_hash}".encode()).hexdigest()[:16]
        entry = CacheEntry(
            verdict="VERIFIED",
            spec_hash=spec_hash,
            impl_hash=impl_hash,
            toolchain_hash=toolchain_hash,
            rechecked_from_toolchain=prev_tc,
        )
        store(cache_dir, key, entry)
        return RecheckResult(passed=True, entry=entry, previous_toolchain_hash=prev_tc)
    return RecheckResult(passed=False, entry=near, previous_toolchain_hash=prev_tc)


def store(cache_dir: Path, key: str, entry: CacheEntry) -> None:
    """Atomically persist `entry` via temp-file + `os.replace`."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    target = _entry_path(cache_dir, key)
    payload = json.dumps(asdict(entry), indent=2)
    fd, tmp_name = tempfile.mkstemp(dir=cache_dir, prefix=f".{key}.", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(payload)
            f.flush()
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def get_or_verify(
    dfy_path: Path,
    cache_dir: Path = DEFAULT_CACHE_DIR,
    lock_path: Path = DEFAULT_TOOLCHAIN_LOCK,
    spec_path: Path | None = None,
) -> tuple[CacheEntry, bool]:
    """Returns `(entry, was_cache_hit)`.

    When `spec_path` points to a `specs/<Name>.locked.json` containing a
    `draft_spec`, verification failures automatically fuzz against a checker
    generated directly from the locked spec (zero hand-written `.witness.json`
    sidecar needed). Falls back to `<name>.witness.json` when no structured
    locked spec is provided.
    """
    spec_hash, impl_hash, toolchain_hash = compute_hashes(dfy_path, spec_path=spec_path, lock_path=lock_path)
    if spec_path is not None:
        locked = load_locked_spec(spec_path)
        bind = check_contract_binding(Path(dfy_path).read_text(encoding="utf-8"), locked)
        if not bind.matched:
            return (
                CacheEntry(
                    verdict="SPEC_DRIFT",
                    failed_check="; ".join(bind.violations),
                    spec_hash=spec_hash,
                    impl_hash=impl_hash,
                    toolchain_hash=toolchain_hash,
                ),
                False,
            )

    key = hashlib.sha256(f"{spec_hash}|{impl_hash}|{toolchain_hash}".encode()).hexdigest()[:16]
    cached = load(cache_dir, key)

    if cached and cached.verdict in ("VERIFIED", "REFUTED"):
        return cached, True
    if cached and cached.verdict == "UNKNOWN" and cached.retries_used >= UNKNOWN_RETRY_BUDGET:
        return cached, True

    near = find_near_hit(cache_dir, spec_hash, impl_hash)
    verify_result = verify(dfy_path)
    if verify_result.passed:
        rechecked_from = near.toolchain_hash if (near and near.toolchain_hash != toolchain_hash) else None
        entry = CacheEntry(
            verdict="VERIFIED",
            spec_hash=spec_hash,
            impl_hash=impl_hash,
            toolchain_hash=toolchain_hash,
            rechecked_from_toolchain=rechecked_from,
        )
    elif verify_result.timed_out:
        retries_used = (cached.retries_used + 1) if cached else 0
        entry = CacheEntry(
            verdict="UNKNOWN",
            trials_run=0,
            retries_used=retries_used,
            spec_hash=spec_hash,
            impl_hash=impl_hash,
            toolchain_hash=toolchain_hash,
        )
    else:
        locked_draft = None
        if spec_path is not None:
            locked_draft = draft_spec_from_locked(load_locked_spec(spec_path))

        fuzz_result: FuzzResult | None = None
        if locked_draft is not None:
            try:
                fuzz_result = fuzz_against_spec(dfy_path, locked_draft)
            except Exception as exc:
                logger.warning("Spec-derived fuzzing failed for %s: %s", dfy_path, exc)
                fuzz_result = None

        if fuzz_result is None:
            sidecar = spec_path_for(dfy_path)
            if sidecar.exists():
                fuzz_spec = load_fuzz_spec(sidecar)
                fuzz_result = fuzz(dfy_path, fuzz_spec)
            else:
                fuzz_result = FuzzResult(verdict="UNKNOWN", trials_run=0)

        if fuzz_result.verdict == "REFUTED":
            entry = CacheEntry(
                verdict="REFUTED",
                witness_input=list(fuzz_result.witness_input),
                witness_output=fuzz_result.witness_output,
                failed_check=fuzz_result.failed_check,
                spec_hash=spec_hash,
                impl_hash=impl_hash,
                toolchain_hash=toolchain_hash,
            )
        else:
            retries_used = (cached.retries_used + 1) if cached else 0
            entry = CacheEntry(
                verdict="UNKNOWN",
                trials_run=fuzz_result.trials_run,
                retries_used=retries_used,
                spec_hash=spec_hash,
                impl_hash=impl_hash,
                toolchain_hash=toolchain_hash,
            )

    store(cache_dir, key, entry)
    return entry, False
