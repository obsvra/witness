"""Tiny stdlib .env loader -- avoids pulling in python-dotenv for
something this simple (parse KEY=VALUE lines, skip comments/blanks).
Never overwrites a real env var that's already set."""

from __future__ import annotations

import os
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parent.parent


def load_env(path: Path | None = None) -> None:
    candidates = (
        [path]
        if path is not None
        else [
            Path.cwd() / ".env",
            _REPO_ROOT / ".env",
            Path.cwd() / ".witness.env.defaults",
            _REPO_ROOT / ".witness.env.defaults",
        ]
    )
    seen: set[Path] = set()
    for env_path in candidates:
        resolved = env_path.resolve()
        if resolved in seen or not env_path.exists():
            continue
        seen.add(resolved)
        for line in env_path.read_text().splitlines():
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.strip()
            value = value.strip()
            if value and value[0] in ("'", '"'):
                quote = value[0]
                end = value.find(quote, 1)
                value = value[1:end] if end != -1 else value[1:]
            elif "#" in value:
                # Strip inline comments on unquoted values (matching python-dotenv).
                value = value.split("#", 1)[0].strip()
            if key and value and key not in os.environ:
                os.environ[key] = value
