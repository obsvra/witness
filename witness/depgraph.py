"""Dependency-graph framework for stage [7]'s re-verification tracking --
backend-agnostic (a WhyML function and a Dafny function could in
principle both appear as nodes, though nothing currently declares a
cross-backend edge).

Scaffolding, not a fully proven system, by explicit direction: no real
multi-function corpus exists yet to exercise this against for real, so
this is tested against small synthetic dependency sets rather than a
real corpus. Real end-to-end exercise (does changing B actually cause A
to be correctly re-verified) is an open gap until a second real function
declares a dependency on a first -- noted honestly, not claimed as
covered, matching how this project has tracked every other
implemented-but-unexercised path.

Dependencies are explicitly DECLARED, not inferred from parsing a spec's
own body/calls -- automatic call-graph extraction is a separate, bigger
effort than this framework is trying to be. A locked spec gains a
`depends_on: list[str]` field (function names); everything here just
walks those declared edges.
"""

from __future__ import annotations

import json
from pathlib import Path

DEFAULT_SPECS_DIR = Path(__file__).resolve().parent.parent / "specs"


def build_graph(edges: dict[str, list[str]]) -> dict[str, set[str]]:
    """Normalize a {name: [depends_on...]} mapping into {name: set(...)}.

    Pure and synchronous on purpose -- no IO here, so the traversal logic
    below can be tested against small synthetic graphs without needing
    real locked-spec files on disk.
    """
    return {name: set(deps) for name, deps in edges.items()}


def load_graph(specs_dir: Path = DEFAULT_SPECS_DIR) -> dict[str, set[str]]:
    """Load the declared dependency edges from every `*.locked.json` in
    `specs_dir`. A locked spec with no `depends_on` field (the common
    case today -- see DESIGN.md's MVP scope, single-function usage)
    contributes an empty dependency set, not an error."""
    edges: dict[str, list[str]] = {}
    for path in specs_dir.glob("*.locked.json"):
        data = json.loads(path.read_text())
        edges[data["method_name"]] = data.get("depends_on", [])
    return build_graph(edges)


def stale_dependents(changed_name: str, graph: dict[str, set[str]]) -> set[str]:
    """Everything that transitively depends on `changed_name`, via BFS
    over the declared edges. Cycle-guarded (a `visited` set) even though
    a real mutual dependency shouldn't occur in this project's pure-
    function style -- a malformed or hand-edited `depends_on` declaring
    one is a bug to survive, not a reason to hang.

    `changed_name` itself is never included in the result -- this
    answers "what else needs re-checking", not "what changed".
    """
    dependents: dict[str, set[str]] = {}
    for name, deps in graph.items():
        for dep in deps:
            dependents.setdefault(dep, set()).add(name)

    stale: set[str] = set()
    frontier = [changed_name]
    while frontier:
        current = frontier.pop()
        for dependent in dependents.get(current, ()):
            if dependent not in stale:
                stale.add(dependent)
                frontier.append(dependent)
    return stale
