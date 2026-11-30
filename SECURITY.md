# Security Policy

## Security Model

Witness is designed around a strict **untrusted-LLM / deterministic-verifier** boundary:

1. **No LLM output is trusted as a proof.** Every synthesized contract and implementation is mechanically checked by the pinned verifier toolchain (`Dafny 4.11.0` + `Z3 4.12.1`) before confirmation, locking, or code export.
2. **Anti-cheat enforcement.** `witness/sanity_gate.py` strips comments and string literals and rejects any specification or implementation containing `assume`, `{:axiom}`, `{:verify false}`, `{:extern}`, `expect`, or vacuous `requires false` clauses.
3. **No unverified exports.** `witness build` always runs full verification (never `--no-verify`) and anti-cheat checks prior to emitting Python, TypeScript/JS, Rust, C#, or Go artifacts.
4. **Local-only web UI.** `witness ui` binds exclusively to `127.0.0.1` by default and confines `/api/file` artifact inspection strictly within the repository root (rejecting path traversal attempts with HTTP 403).

## Reporting a Vulnerability

If you discover a soundness bypass (e.g., an anti-cheat evasion that allows an unproven function to verify or export), a path-traversal issue in `witness ui`, or another security concern:

- Please **do not** open a public issue with exploit details.
- Report it privately via GitHub Security Advisories on [`obsvra/witness`](https://github.com/obsvra/witness/security/advisories/new) or contact Obsvra via [obsvra.com](https://obsvra.com).

We will acknowledge reports promptly and coordinate a fix before public disclosure.
