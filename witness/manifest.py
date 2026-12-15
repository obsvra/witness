"""Repo manifest (`witness.toml`) loader and zero-config function discovery (Track 1).

Maps every verified function in a repository to its `.dfy` implementation,
optional locked spec (`specs/<Name>.locked.json`), and dependencies (combining
explicit `depends_on` edges from `witness.toml` / locked specs with automatic
detection of Dafny `include "..."` directives).
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from witness.lock import load_locked_spec

DEFAULT_MANIFEST_NAME = "witness.toml"
DEFAULT_TOOLCHAIN_LOCK = "witness-toolchain.lock"

_INCLUDE_RE = re.compile(r'^\s*include\s+"([^"]+)"', re.MULTILINE)
_METHOD_RE = re.compile(r"\bmethod\s+(?:\{[^}]*\}\s*)*(?P<name>[A-Za-z_][A-Za-z0-9_']*)\s*\(")


@dataclass(frozen=True)
class FunctionEntry:
    name: str
    impl_path: Path
    spec_path: Path | None = None
    depends_on: list[str] = field(default_factory=list)
    included_files: list[Path] = field(default_factory=list)


@dataclass(frozen=True)
class RepoManifest:
    root: Path
    toolchain_lock: Path
    functions: list[FunctionEntry] = field(default_factory=list)

    def dependency_map(self) -> dict[str, list[str]]:
        return {fn.name: list(fn.depends_on) for fn in self.functions}


def _detect_dafny_includes(dfy_path: Path) -> list[Path]:
    """Return resolved paths of local `include "..."` targets in `dfy_path`."""
    if not dfy_path.exists():
        return []
    text = dfy_path.read_text()
    out: list[Path] = []
    for raw_inc in _INCLUDE_RE.findall(text):
        inc_path = (dfy_path.parent / raw_inc).resolve()
        out.append(inc_path)
    return out


def detect_dafny_includes_recursive(dfy_path: Path) -> list[Path]:
    """Return sorted resolved paths of all transitive local `include "..."` targets."""
    root_resolved = Path(dfy_path).resolve()
    queue = _detect_dafny_includes(root_resolved)
    seen: set[Path] = {root_resolved}
    closure: list[Path] = []
    while queue:
        cand = queue.pop(0).resolve()
        if cand in seen:
            continue
        seen.add(cand)
        closure.append(cand)
        if cand.exists():
            queue.extend(_detect_dafny_includes(cand))
    return sorted(closure)


def _infer_method_name(dfy_path: Path) -> str:
    text = dfy_path.read_text()
    matches = [m.group("name") for m in _METHOD_RE.finditer(text)]
    for name in reversed(matches):
        if not name.startswith(("Check", "WitnessCheck")):
            return name
    return matches[-1] if matches else dfy_path.stem


def _merge_detected_dependencies(entries: list[FunctionEntry]) -> list[FunctionEntry]:
    """Augment each entry's `depends_on` with any function whose `impl_path`
    is directly `include`d by that entry's `.dfy` file."""
    by_resolved_impl = {fn.impl_path.resolve(): fn.name for fn in entries}
    merged: list[FunctionEntry] = []
    for fn in entries:
        deps = list(fn.depends_on)
        for inc in fn.included_files:
            dep_name = by_resolved_impl.get(inc.resolve())
            if dep_name and dep_name != fn.name and dep_name not in deps:
                deps.append(dep_name)
        merged.append(
            FunctionEntry(
                name=fn.name,
                impl_path=fn.impl_path,
                spec_path=fn.spec_path,
                depends_on=deps,
                included_files=fn.included_files,
            )
        )
    return merged


def load_manifest(manifest_path: Path) -> RepoManifest:
    """Load a `witness.toml` manifest file."""
    manifest_path = Path(manifest_path).resolve()
    root = manifest_path.parent
    with open(manifest_path, "rb") as f:
        data = tomllib.load(f)

    toolchain_cfg = data.get("toolchain") or {}
    lock_rel = toolchain_cfg.get("lock", DEFAULT_TOOLCHAIN_LOCK)
    lock_path = (root / lock_rel).resolve()

    raw_entries: list[FunctionEntry] = []
    for item in data.get("functions", []):
        impl_path = (root / item["impl"]).resolve()
        spec_rel = item.get("spec")
        spec_path = (root / spec_rel).resolve() if spec_rel else None
        deps = list(item.get("depends_on", []))

        # Also pull declared `depends_on` from the locked spec if present.
        if spec_path is not None and spec_path.exists():
            locked = load_locked_spec(spec_path)
            for d in locked.depends_on:
                if d not in deps:
                    deps.append(d)

        raw_entries.append(
            FunctionEntry(
                name=item["name"],
                impl_path=impl_path,
                spec_path=spec_path,
                depends_on=deps,
                included_files=_detect_dafny_includes(impl_path),
            )
        )

    return RepoManifest(
        root=root,
        toolchain_lock=lock_path,
        functions=_merge_detected_dependencies(raw_entries),
    )


def discover_manifest(root: Path) -> RepoManifest:
    """Load `root/witness.toml` if present, otherwise auto-discover `src/*.dfy`
    paired with matching `specs/<MethodName>.locked.json`."""
    root = Path(root).resolve()
    manifest_path = root / DEFAULT_MANIFEST_NAME
    if manifest_path.exists():
        return load_manifest(manifest_path)

    src_dir = root / "src"
    specs_dir = root / "specs"
    lock_path = root / DEFAULT_TOOLCHAIN_LOCK

    raw_entries: list[FunctionEntry] = []
    if src_dir.exists():
        for dfy_path in sorted(src_dir.glob("*.dfy")):
            if dfy_path.name.endswith("_tests.dfy") or dfy_path.name.endswith(".generated.dfy"):
                continue
            method_name = _infer_method_name(dfy_path)
            candidate_spec = specs_dir / f"{method_name}.locked.json"
            spec_path = candidate_spec if candidate_spec.exists() else None
            deps: list[str] = []
            if spec_path is not None:
                deps = list(load_locked_spec(spec_path).depends_on)
            raw_entries.append(
                FunctionEntry(
                    name=method_name,
                    impl_path=dfy_path.resolve(),
                    spec_path=spec_path.resolve() if spec_path else None,
                    depends_on=deps,
                    included_files=_detect_dafny_includes(dfy_path),
                )
            )

    return RepoManifest(
        root=root,
        toolchain_lock=lock_path,
        functions=_merge_detected_dependencies(raw_entries),
    )
