# What `VERIFIED` Means

> **Summary:** When Witness prints `VERIFIED` (exit `0`), a pinned Dafny + Z3 solver has mathematically proven every precondition and postcondition of your bound contract across all inputs in Dafny's semantics, after deterministic anti-cheat, audit, and spec-binding checks passed.

---

## 1. Where the **Bind** Stage Sits

Witness inserts an explicit **Bind** check between locking a confirmed specification and trusting any proof, build, or bundle downstream:

```text
[4] Lock & hash (specs/<Name>.locked.json)
        │
        ▼
[Bind] Mechanical contract binding (witness/contract_bind.py)
        │  Asserts src/<name>.dfy preserves the exact locked signature,
        │  parameters, return types, datatypes, requires, and ensures.
        │  Divergence fails closed with SPEC_DRIFT (exit 4).
        ▼
[6] Proof construction & [8] Build / Bundle / CI gate
        Re-runs Bind + anti-cheat + dafny audit on every verify, build, and bundle.
```

---

## 2. What `VERIFIED` Guarantees

A `VERIFIED` result (`exit 0`) mechanically establishes all of the following:

1. **Pinned toolchain execution:** Proof ran under the exact compiler/solver versions declared in [`witness-toolchain.lock`](../witness-toolchain.lock) (**Dafny 4.11.0 + Z3 4.12.1**), verified by SHA-256 checksum on install (`scripts/install-toolchain.sh`) and fingerprinted into cache keys (`dafny_binary_fingerprint`).
2. **Mechanical spec binding:** The Dafny implementation header, datatypes, preconditions (`requires`), and postconditions (`ensures`) match the human-confirmed lockfile (`specs/<Name>.locked.json`). Modifying a postcondition or signature in `.dfy` fails closed with **`SPEC_DRIFT` (`exit 4`)**.
3. **Zero anti-cheat / verifier bypass constructs:** Both deterministic syntax scanning and `dafny audit` (fail-closed) verified that the code contains no `assume`, `{:axiom}`, `{:verify false}`, `{:extern}`, `expect`, or trivially vacuous `requires false` shortcuts.
4. **Constructive non-vacuity (on drafted specs):** Stage 1 constructively proves (`NonVacuous()`) that at least one valid input satisfies all preconditions, so postconditions cannot hold vacuously.
5. **Fresh or validly cached verdict:** If served from `.witness-cache/`, the cached entry matches the 4-part tuple `(spec_hash, impl_hash, dep_hash, toolchain_hash)` (including transitive local `include "..."` files), or passed Tier-1 artifact re-verification under the current toolchain.

---

## 3. Trusted Computing Base (TCB)

Accepting a `VERIFIED` verdict means trusting:

- **Dafny 4.11.0 & Z3 4.12.1** (verifier, translation to target languages, and SMT solver).
- **`witness-toolchain.lock` & `scripts/install-toolchain.sh`** SHA-256 verification and the host OS / Python / target runtime executing the compiled output.
- **Witness's deterministic gates** (`contract_bind.py`, `sanity_gate.py`, `syntax_gate.py`, `dafny_runner.py`, and fail-closed `dafny audit` invocation).
- **Generated host-language wrappers and shims**, including the zero-dependency `BigInt` Euclidean arithmetic shim bundled with `--target js` / `--target ts` (`witness/build.py`), and native marshalling wrappers in `witness/build_native.py`.
- **Sigstore bundle / attestation verification tools** (`cosign`, JDK 17+, or .NET runtime) when distributing `witness bundle` or `--signing-key` provenance artifacts.

LLMs (Stage 1, Stage 2, Stage 6) are **not** in the TCB: every contract, critique finding, and proof candidate is checked deterministically by the prover and gates above.

---

## 4. What `VERIFIED` Does *Not* Cover (Explicit Non-Goals & Known Limits)

- **Narrowing integer boundaries on fixed-width targets:** Dafny `int` and `nat` are mathematical unbounded integers. Currently, **Go (`big.Int.Int64()` / `int64`)**, **Rust (`i64`)**, and **C-ABI (`int64_t`)** exports narrow Dafny integers to 64-bit signed values without explicit runtime range traps at the FFI boundary. Python and Node.js JS/TS preserve arbitrary-precision integers cleanly (`int` / `BigInt`).
- **Effectful shells & unmodeled I/O:** HTTP handlers, SQL queries, queues, retries, UI rendering, and anything outside the pure verifiable core are out of scope of the proof (`witness triage` separates them explicitly).
- **Omitted requirements & relational ambiguity:** A formal proof checks consistency between the implementation and the *locked spec*, not requirements you never stated or edge cases you chose not to pin down. (Witness detects non-unique outputs in Stage 3 via `"may return"` prompts; pinning every accepted example into an explicit `ensures` clause or generated regression test is planned work.)
- **Reviewer identity authentication:** `decided_by` / `confirmed_by` metadata labels are currently informational rather than cryptographically signed per-reviewer identity assertions.

---

## 5. CI Exit Codes (Fail Closed)

Every verification gate (`witness verify`, `witness verify --all`) maps outcomes strictly without ambiguity:

| Exit Code | Verdict | Meaning |
|---|---|---|
| `0` | `VERIFIED` | Bound to locked spec, anti-cheat & `dafny audit` clean, proven by Dafny/Z3. |
| `1` | `REFUTED` | Concrete counterexample violates the locked contract — real bug, blocks merge. |
| `2` | `UNKNOWN` | Prover timed out or lacked an invariant/lemma — blocks merge conservatively. |
| `3` | `ERROR` | Verification harness or toolchain execution error (fail closed, blocks merge). |
| `4` | `SPEC_DRIFT` | Implementation contract diverged from `specs/<Name>.locked.json` — blocks merge. |
