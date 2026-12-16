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
  Bind["Bind Stage\nMechanical contract match (SPEC_DRIFT exit 4)"]
  S6["Stage 6: Proof Construction\nLLM-guided implementation + loop invariants verified by Dafny/Z3"]
  S57["Stages 5 & 7: Incremental CI & Multi-Language Export\n4-part depgraph cache · REFUTED/UNKNOWN disambiguation · 7 compiled targets"]

  S0 --> S1 --> G1 --> S2 --> G2 --> S3
  S3 -- "Any rejected\n(bounded redraft + regression gate)" --> S1
  S3 -- "All accepted" --> S4 --> Bind --> S6 --> S57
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
- **Bind Stage (`witness/contract_bind.py`):** Mechanically verifies that `.dfy` implementations match the exact locked datatypes, parameters, returns, `requires`, and `ensures` in `specs/<Name>.locked.json` (re-checked on `verify`, `build`, and `bundle`, failing closed with `SPEC_DRIFT` exit `4`). See [`docs/WHAT_VERIFIED_MEANS.md`](WHAT_VERIFIED_MEANS.md) for full guarantees and the Trusted Computing Base.
- **Stage 6 — Proof Construction (`witness/implement.py`):** Iteratively synthesizes an implementation body and helper lemmas until Dafny/Z3 proves every obligation with zero cheating constructs (`assume`/`{:axiom}`/`requires false` banned, plus fail-closed `dafny audit`).
- **Stages 5 & 7 — Incremental CI, Disambiguation & Multi-Language Build (`witness/repo_verify.py`, `witness/depgraph.py`, `witness/cache.py`, `witness/fuzz.py`, `witness/build.py`, `witness/build_native.py`, `witness/testgen.py`):**
  - **4-part content-addressed cache** `(spec_hash, impl_hash, dep_hash, toolchain_hash)` with topological ordering, transitive local `include "..."` / `depends_on` invalidation (`witness verify --all`), `dafny_binary_fingerprint`, and Tier-1 proof artifact recheck across toolchain bumps.
  - **Honest verdict disambiguation:** failed proofs are tested against a subprocess-isolated contract checker (`fuzz.py`) to separate **`REFUTED`** (real bug with concrete counterexample, exit `1`) from **`UNKNOWN`** (prover/invariant gap, exit `2`) and fail-closed **`ERROR`** (`exit 3`), never conflating them.
  - **Verified host-language compilation (`witness build`):** refuses cheating, spec-drifted, or unproven code (never passes `--no-verify`) and emits idiomatic libraries across all **7 targets** (**Python, TypeScript, JavaScript, Rust + C-ABI `.h`, C#/.NET, Go, Java 17+**) with algebraic `datatype` and tuple marshalling.
  - **Signed JVM & .NET Bundles (`witness bundle`, [`docs/BUNDLE_FORMAT.md`](BUNDLE_FORMAT.md)):** packages unmodified Dafny-compiled bytecode (`code.jar` / `code.dll`), a machine-readable contract manifest (`witness-manifest.json`) with explicit `exports`, per-function `verdict` / `locked_spec_hash`, `pre*`/`post*` boolean checkers, and bytecode purity attestations (`no_io`, `no_clock`, `no_threads`, `no_random`), a **Sigstore Bundle v0.3** (`bundle.sigstore.json`, DSSE + in-toto Statement v1, verifiable via `cosign` or pure JDK 17+), and optional `triage.json` handoff metadata.

---

## 2. Provider-Agnostic Inference (`witness/llm.py`)

Witness routes each stage (`1`, `2`, `6`) independently by configuration (`WITNESS_STAGE{1,2,6}_MODEL` / `WITNESS_STAGE{1,2,6}_PROVIDER`):
- **Google Gemini Developer API** (`google-genai`, native JSON schema + bounded thinking budget with `MAX_TOKENS` recovery)
- **Anthropic** (`anthropic`, forced structured `tool_choice`)
- **OpenAI & OpenRouter** (`openai`, forced function calling with transient retry; supports custom gateways via `WITNESS_OPENAI_BASE_URL` / `OPENAI_BASE_URL`)
- **Amazon Bedrock** (`bedrock/<modelId>` or `us.anthropic.*` / `amazon.nova-*` / `meta.*` via Converse API forced `toolConfig`/`toolChoice` with JSON-prompt fallback and throttling retry; supports zero-dependency Bedrock API keys via `AWS_BEARER_TOKEN_BEDROCK` or standard AWS IAM/SSO via optional `boto3`)
- **Local OpenAI-Compatible Servers** (`ollama/<model>` or `local/<model>`, defaulting to Ollama `http://localhost:11434/v1` or `WITNESS_LOCAL_BASE_URL` / `OLLAMA_HOST`, using `response_format: json_schema` with `json_object` fallback and `<think>` block stripping — compatible with Ollama, LM Studio, vLLM, `llama.cpp`, and MLX)

Running different model families for drafting (Stage 1) and adversarial critique (Stage 2) helps prevent shared blind spots.

### 2.1 Empirical Stress Test: Soundness Under Weak Proposers

> **A weaker model does not lower Witness's soundness bar — it only lowers throughput.**

To stress-test the untrusted-proposer model behind the local `ollama/<model>` adapter, we ran Stage 1 (`draft_spec`) on an intentionally tiny, heavily quantized local model (`bonsai-8b:latest`, `1.2 GB`, Q2_0) over local Ollama using the prompt:

> *"Given a non-negative integer fee in cents and a maximum cap in cents, return the smaller of the fee and the cap."*

Strict `response_format: json_schema` succeeded on the wire in `34.29s` — structurally, the API returned a completely valid `DraftSpec` JSON payload. Inside that payload, however, the quantized model hallucinated both an invalid generic type (`nat<int>`) and raw English prose inside a postcondition:

```dafny
method getFeeCapLimit(fee: nat<int>, cap: nat<int>) returns (limit: nat<int>)
  requires fee >= 0
  requires cap >= 0
  ensures returns the smaller of the fee and the cap
{
  // implementation goes here -- stage [6], not this stage
}
```

Before that draft could reach adversarial critique, human review, or spec locking, `check_draft_syntax` (`witness/syntax_gate.py`) ran deterministic anti-cheat scanning and Dafny 4.11 resolution (`3.25s`, zero LLM calls) and blocked it cold:

```text
passed = False  (3.25s, 0 anti-cheat violations)
  draft.dfy(1,30): Error: closeparen expected
    method getFeeCapLimit(fee: nat<int>, cap: nat<int>) returns (limit: nat<int>)
                                  ^
  draft.dfy(4,10): Error: invalid UnaryExpression
    ensures returns the smaller of the fee and the cap
            ^
```

Strict schema decoding guarantees JSON formatting, not semantic soundness. Placing a deterministic verifier gate behind every model proposal means underpowered or off-distribution weights fail loudly in Stage 1 instead of silently shipping bogus contracts.

---

## 3. Swappable Verification Backends

The core pipeline is intended to decouple upstream intent confirmation from any single theorem prover (`DraftSpec` currently uses Dafny syntax strings directly, with backend selection threaded via `backend: str` as an interim seam):
- **Dafny 4.11.0 + Z3 4.12.1 (Primary):** Full end-to-end support across all stages, `Bind`, `witness ui`, incremental CI caching, `dafny generate-tests`, signed JVM/.NET bundles, and all 7 host-language targets.
- **WhyML / Why3 (Parked — Intentional):** Parallel-track prototype across `witness/verifier_whyml.py`, `witness/cache_whyml.py`, `witness/fuzz_whyml.py`, and `backend="whyml"` hooks in drafting, syntax gating, and critique (lacks Stage 6, build/export, and CI coverage). Intentionally parked while the Dafny-first product experience and trust hardening stabilize; skipped in standard CI on purpose.
- **Planned v1.0 Direction:** Extracting a unified `witness/backends/` Spec IR protocol and adding pluggable proof synthesis + backends (such as **Verus** and resumed **Why3**), maintaining all 7 build targets while staggering target implementations across newly swapped-in backends.
