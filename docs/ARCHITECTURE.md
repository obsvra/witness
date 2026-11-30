# Witness Architecture

Witness is an adversarial autoformalization and formal-verification harness built around one strict principle:

> **Treat every LLM as an untrusted, swappable proposal generator behind deterministic theorem-prover gates.**

No LLM output is ever trusted as a proof, and no human is ever asked to read formal notation to validate intent.

---

## 1. End-to-End Pipeline (Stages 0–7)

```mermaid
flowchart TD
  S0["Stage 0: Triage\nIsolate pure Verifiable Core vs Effectful Shell"]
  S1["Stage 1: Contract Synthesis\nPlain English -> Dafny spec (+ optional --two-step ontology lock)"]
  G1["Deterministic Soundness Gates\nAnti-cheat AST/text scan · Dafny type/framing check · Constructive NonVacuous()"]
  S2["Stage 2: Adversarial Critique\nConcrete examples + Z3 Symbolic AdversaryAttack (--extract-counterexample)"]
  G2["Mechanical Verification Gate\nConfirmAttack() / CheckCandidate() proves every edge case is genuinely possible"]
  S3["Stage 3: Human Confirmation\nPlain-English Accept/Reject cards in CLI or witness ui (with optional notes)"]
  S4["Stage 4: Spec Lock\nImmutable SHA-256 specs/<Name>.locked.json + decision audit trail"]
  S6["Stage 6: Proof Construction\nLLM-guided implementation + loop invariants verified by Dafny/Z3"]
  S57["Stages 5 & 7: Incremental CI & Multi-Language Export\n4-part depgraph cache · REFUTED/UNKNOWN disambiguation · 6 compiled targets"]

  S0 --> S1 --> G1 --> S2 --> G2 --> S3
  S3 -- "Any rejected\n(bounded redraft + regression gate)" --> S1
  S3 -- "All accepted" --> S4 --> S6 --> S57
```

### Stage Details
- **Stage 0 — Triage (`witness/triage.py`):** Separates a messy product requirement into pure, narrow-contract **Verifiable Core** components (arithmetic, state transitions, invariants, permissions) versus **Effectful Shell** boundaries (HTTP, databases, retries, UI).
- **Stage 1 — Spec Synthesis & Soundness Gates (`witness/draft.py`, `witness/ontology.py`, `witness/sanity_gate.py`, `witness/syntax_gate.py`):**
  - Translates natural language into a formal Dafny specification (with optional `--two-step` ontology extraction that locks algebraic `datatype`s and resolves upfront ambiguities before contract synthesis).
  - Runs deterministic **anti-cheat checks** banning `assume`, `{:axiom}`, `{:verify false}`, `{:extern}`, `expect`, and `requires false`.
  - Runs **constructive non-vacuity checks** (`IsVacuous` + Z3 `--extract-counterexample` → `lemma NonVacuous()`) so preconditions cannot silently degenerate to `false`.
- **Stage 2 — Cross-Model Concrete & Symbolic Adversarial Critique (`witness/critique.py`, `witness/symbolic_critique.py`):**
  - **Concrete critique:** proposes concrete `(inputs, output)` edge cases and checks each mechanically against the spec before showing it to the user.
  - **Z3 symbolic critique:** translates critic attack predicates into `lemma AdversaryAttack(...)` with `ensures !(attack_predicate)`, extracts concrete counterexamples via `dafny verify --extract-counterexample`, and constructively re-verifies every extracted witness via `lemma ConfirmAttack()`.
  - **Hybrid mode (`--critique-mode hybrid`):** combines both passes and deduplicates overlapping findings across critics.
- **Stage 3 — Bounded Closed-Loop Confirmation (`witness/confirm.py`, `witness/converge.py`, `witness/ui.py`):**
  - Surfaces only mechanically verified edge cases in plain English (`Calling PostTransaction(balance=10, amount=-35) returns (true, -35)`).
  - Rejections capture optional natural-language notes and trigger an automatic redraft; a deterministic **regression gate** checks that revised specs preserve previously accepted examples while excluding rejected ones (adapting cleanly when a user explicitly changes units/representations such as dollars → cents).
- **Stage 4 — Spec Lock (`witness/lock.py`):** Writes an immutable, content-hashed `specs/<Name>.locked.json` recording the canonical contract and all confirmation decisions.
- **Stage 6 — Proof Construction (`witness/implement.py`):** Iteratively synthesizes an implementation body and helper lemmas until Dafny/Z3 proves every obligation with zero cheating constructs.
- **Stages 5 & 7 — Incremental CI, Disambiguation & Multi-Language Build (`witness/repo_verify.py`, `witness/depgraph.py`, `witness/cache.py`, `witness/fuzz.py`, `witness/build.py`, `witness/build_native.py`, `witness/testgen.py`):**
  - **4-part content-addressed cache** `(spec_hash, impl_hash, dep_hash, toolchain_hash)` with topological ordering and transitive `include` / `depends_on` invalidation (`witness verify --all`).
  - **Honest verdict disambiguation:** failed proofs are tested against a fuzz/contract checker to separate **`REFUTED`** (real bug with concrete counterexample, exit `1`) from **`UNKNOWN`** (prover/invariant gap, exit `2`), never conflating the two.
  - **Verified host-language compilation (`witness build`):** refuses cheating or unproven code (never passes `--no-verify`) and emits idiomatic libraries for **Python, TypeScript/JS, Rust (+ C-ABI `.h`), C# (.NET), and Go** with algebraic `datatype` and tuple marshalling.

---

## 2. Provider-Agnostic Inference (`witness/llm.py`)

Witness routes each stage (`1`, `2`, `6`) independently by configuration (`WITNESS_STAGE{1,2,6}_MODEL` / `WITNESS_STAGE{1,2,6}_PROVIDER`):
- **Google Gemini Developer API** (`google-genai`, native JSON schema + bounded thinking budget with `MAX_TOKENS` recovery)
- **Anthropic** (`anthropic`, forced structured `tool_choice`)
- **OpenAI & OpenRouter** (`openai`, forced function calling with transient retry)

Running different model families for drafting (Stage 1) and adversarial critique (Stage 2) helps prevent shared blind spots.

---

## 3. Swappable Verification Backends

The core pipeline is designed to stay decoupled from any single theorem prover:
- **Dafny 4.11.0 + Z3 4.12.1 (Primary):** Full end-to-end support across all stages, `witness ui`, incremental CI caching, `dafny generate-tests`, and 6 host-language targets.
- **WhyML / Why3 (Parallel Track):** Implemented across `witness/verifier_whyml.py`, `witness/cache_whyml.py`, `witness/fuzz_whyml.py`, and `backend="whyml"` hooks in drafting, syntax gating, critique, and proof construction.
- **Planned v1.0 Direction:** Extracting a unified `witness/backends/` protocol and adding a **Verus** backend for zero-runtime-overhead native Rust verification.
