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
import os
import tempfile
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path

from witness.fuzz import fuzz, fuzz_against_spec, load_fuzz_spec, spec_path_for
from witness.lock import draft_spec_from_locked, load_locked_spec
from witness.verifier import verify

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


def _toolchain_fingerprint(lock_path: Path) -> str:
    with open(lock_path, "rb") as f:
        data = tomllib.load(f)
    return f"{data['dafny_version']}+{data['z3_version']}"


def compute_hashes(
    dfy_path: Path,
    spec_path: Path | None = None,
    lock_path: Path = DEFAULT_TOOLCHAIN_LOCK,
) -> tuple[str, str, str]:
    """Compute `(spec_hash, impl_hash, toolchain_hash)` independently.

    When `spec_path` (e.g. `specs/<Name>.locked.json`) is given, spec and
    implementation are hashed separately so a spec-only or impl-only edit is
    distinguishable. When omitted, falls back to hashing `dfy_path` for both.
    """
    impl_bytes = Path(dfy_path).read_bytes()
    impl_hash = hashlib.sha256(impl_bytes).hexdigest()[:16]
    spec_hash = (
        hashlib.sha256(Path(spec_path).read_bytes()).hexdigest()[:16]
        if spec_path is not None
        else impl_hash
    )
    toolchain_hash = hashlib.sha256(_toolchain_fingerprint(lock_path).encode()).hexdigest()[:16]
    return spec_hash, impl_hash, toolchain_hash


def compute_key(
    dfy_path: Path,
    lock_path: Path = DEFAULT_TOOLCHAIN_LOCK,
    spec_path: Path | None = None,
) -> str:
    spec_hash, impl_hash, toolchain_hash = compute_hashes(dfy_path, spec_path=spec_path, lock_path=lock_path)
    return hashlib.sha256(f"{spec_hash}|{impl_hash}|{toolchain_hash}".encode()).hexdigest()[:16]


def _entry_path(cache_dir: Path, key: str) -> Path:
    return cache_dir / f"{key}.json"


def load(cache_dir: Path, key: str) -> CacheEntry | None:
    path = _entry_path(cache_dir, key)
    if not path.exists():
        return None
    return CacheEntry(**json.loads(path.read_text()))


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
    key = hashlib.sha256(f"{spec_hash}|{impl_hash}|{toolchain_hash}".encode()).hexdigest()[:16]
    cached = load(cache_dir, key)

    if cached and cached.verdict in ("VERIFIED", "REFUTED"):
        return cached, True
    if cached and cached.verdict == "UNKNOWN" and cached.retries_used >= UNKNOWN_RETRY_BUDGET:
        return cached, True

    verify_result = verify(dfy_path)
    if verify_result.passed:
        entry = CacheEntry(
            verdict="VERIFIED",
            spec_hash=spec_hash,
            impl_hash=impl_hash,
            toolchain_hash=toolchain_hash,
        )
    else:
        locked_draft = None
        if spec_path is not None:
            locked_draft = draft_spec_from_locked(load_locked_spec(spec_path))

        if locked_draft is not None:
            fuzz_result = fuzz_against_spec(dfy_path, locked_draft)
        else:
            fuzz_spec = load_fuzz_spec(spec_path_for(dfy_path))
            fuzz_result = fuzz(dfy_path, fuzz_spec)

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
