"""Shared Dafny binary resolution, execution with timeouts, and binary fingerprinting."""

from __future__ import annotations

import hashlib
import os
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

DEFAULT_DAFNY_PATH = Path(__file__).resolve().parent.parent / ".toolchain" / "dafny" / "dafny"


def default_dafny_timeout() -> float:
    raw = os.environ.get("WITNESS_DAFNY_TIMEOUT", "").strip()
    if raw:
        try:
            val = float(raw)
            if val > 0:
                return val
        except ValueError:
            pass
    return 120.0


def default_verification_time_limit() -> int:
    raw = os.environ.get("WITNESS_DAFNY_TIME_LIMIT", "").strip()
    if raw:
        try:
            return max(0, int(raw))
        except ValueError:
            pass
    return 30


DEFAULT_DAFNY_TIMEOUT = default_dafny_timeout()


@dataclass(frozen=True)
class DafnyRunResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def combined(self) -> str:
        return (self.stdout or "") + (self.stderr or "")


def resolve_dafny_bin(dafny_bin: Path | str | None = None) -> Path:
    return Path(dafny_bin or os.environ.get("WITNESS_DAFNY_PATH") or DEFAULT_DAFNY_PATH)


_FINGERPRINT_CACHE: dict[tuple[str, int, int], str] = {}


def dafny_binary_fingerprint(dafny_bin: Path | str | None = None) -> str:
    """Return a deterministic fingerprint of the Dafny binary currently in use."""
    binary = resolve_dafny_bin(dafny_bin)
    if not binary.exists():
        return f"missing:{binary}"

    try:
        st = binary.stat()
        cache_key = (str(binary), st.st_mtime_ns, st.st_size)
        if cache_key in _FINGERPRINT_CACHE:
            return _FINGERPRINT_CACHE[cache_key]
        bin_hash = hashlib.sha256(binary.read_bytes()).hexdigest()[:16]
    except OSError:
        return f"unreadable:{binary}"

    version_line = ""
    try:
        proc = subprocess.run(
            [str(binary), "--version"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        version_line = (proc.stdout or proc.stderr or "").strip().splitlines()[0] if (proc.stdout or proc.stderr) else ""
    except (subprocess.TimeoutExpired, OSError, IndexError):
        version_line = ""

    fp = f"{bin_hash}:{version_line}" if version_line else bin_hash
    _FINGERPRINT_CACHE[cache_key] = fp
    return fp


def run_dafny(
    subcommand: str,
    args: list[str],
    *,
    dafny_bin: Path | str | None = None,
    timeout: float | None = None,
    verification_time_limit: int | None = None,
    env: dict[str, str] | None = None,
    runner=subprocess.run,
) -> DafnyRunResult:
    """Run `<dafny> <subcommand> ...` with timeouts and verification time limits."""
    binary = resolve_dafny_bin(dafny_bin)
    extra: list[str] = []
    if subcommand == "verify" and not any(a == "--verification-time-limit" or a.startswith("--verification-time-limit=") for a in args):
        limit = default_verification_time_limit() if verification_time_limit is None else verification_time_limit
        if limit > 0:
            extra = ["--verification-time-limit", str(limit)]

    cmd = [str(binary), subcommand, *extra, *[str(a) for a in args]]
    effective_timeout = default_dafny_timeout() if timeout is None else timeout
    try:
        proc = runner(
            cmd,
            capture_output=True,
            text=True,
            timeout=effective_timeout,
            env=env,
        )
        return DafnyRunResult(
            returncode=int(proc.returncode),
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        stderr = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        note = f"Dafny {subcommand} timed out after {effective_timeout}s"
        full_err = f"{stderr}\n{note}".strip() if stderr else note
        return DafnyRunResult(returncode=124, stdout=stdout, stderr=full_err, timed_out=True)


def verify_dafny_text(
    source: str,
    *,
    dafny_bin: Path | str | None = None,
    timeout: float | None = None,
    verification_time_limit: int | None = None,
    filename: str = "target.dfy",
) -> DafnyRunResult:
    """Write ``source`` to a temporary `.dfy` file and run `dafny verify`."""
    with tempfile.TemporaryDirectory(prefix="witness_verify_") as tmp:
        dfy_path = Path(tmp) / filename
        dfy_path.write_text(source, encoding="utf-8")
        return run_dafny(
            "verify",
            [str(dfy_path)],
            dafny_bin=dafny_bin,
            timeout=timeout,
            verification_time_limit=verification_time_limit,
        )
