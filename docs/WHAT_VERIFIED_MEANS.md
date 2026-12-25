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
- **Generated host-language wrappers and shims**, including the zero-dependency `BigInt` Euclidean arithmetic shim bundled with `--target js` / `--target ts` (`witness/build.py`), and checked native marshalling wrappers in `witness/build_native.py`. Machine-readable `trusted_computing_base` metadata (verifier/solver version & binary fingerprint, enforced gates, integer boundary semantics, wrapper shims, and `not_in_tcb`) is embedded in `witness-manifest.json`, signed DSSE bundle predicates, and `--signing-key` build attestations.
- **Sigstore bundle / attestation verification tools** (`cosign`, JDK 17+, or .NET runtime) when distributing `witness bundle` or `--signing-key` provenance artifacts.

LLMs (Stage 1, Stage 2, Stage 6) are **not** in the TCB: every contract, critique finding, and proof candidate is checked deterministically by the prover and gates above.

---

## 4. What `VERIFIED` Does *Not* Cover (Explicit Non-Goals & Known Limits)

- **Narrowing integer boundaries on fixed-width & JS targets:** Dafny `int` and `nat` are mathematical unbounded integers. On fixed-width 64-bit native targets — **Go (`int64`)**, **C# (`long`)**, **Java (`long` via `longValueExact()`)**, **Rust (`i64`)**, and **C-ABI (`int64_t`)** — generated wrappers **fail closed** with explicit runtime traps (panic / `OverflowException` / `ArithmeticException` / `abort()` on C-ABI) whenever a verified result overflows signed 64-bit range or a caller passes a negative value to a `nat` parameter. **JS/TS** wrappers compute internally in arbitrary-precision `BigNumber` (`BigInt` shim) and **fail closed** with `RangeError` at the JS `number` boundary outside `[Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER]` (`±(2^53 - 1)`) or on negative `nat` inputs. No silent wrapping or rounding occurs. Python (`int`), JVM bundles (`BigInteger`), and .NET bundles (`BigInteger`) preserve arbitrary precision.
- **Effectful shells & unmodeled I/O:** HTTP handlers, SQL queries, queues, retries, UI rendering, and anything outside the pure verifiable core are out of scope of the proof (`witness triage` separates them explicitly).
- **Omitted requirements & relational ambiguity:** A formal proof checks consistency between the implementation and the *locked spec*, not requirements you never stated or edge cases you chose not to pin down. (Witness detects non-unique outputs in Stage 3 via `"may return"` prompts, though pinning every accepted example into an explicit `ensures` clause or generated regression test remains open roadmap work.)
- **Reviewer identity authentication:** Free-text `decided_by` / `confirmed_by` labels are used by default for frictionless local review; teams needing cryptographic per-reviewer attribution can sign decision packets with Ed25519 or ECDSA P-256 keys (`witness review sign`) and enforce verification against a pinned key registry (`witness review import --reviewer-keys <path> --require-signed`). `Witness Statement` distinguishes cryptographically signed reviewers from unsigned manifest metadata explicitly.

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
