# Witness Architecture

Witness is an adversarial autoformalization and formal-verification harness built around one strict principle:

> **Treat every LLM as an untrusted, swappable proposal generator behind deterministic theorem-prover gates.**

No LLM output is ever trusted as a proof, and no human is ever asked to read formal notation to validate intent.

---

## 1. End-to-End Pipeline (Stages 0–8)

```mermaid
flowchart TD
  S0["Stage 0: Triage\nIsolate pure Verifiable Core vs Effectful Shell"]
  S1["Stage 1: Contract Synthesis\nPlain English -> DraftSpec / SpecIR (+ optional --two-step ontology lock)"]
  G1["Deterministic Soundness Gates\nAnti-cheat AST/text scan · Dafny type/framing check · Constructive NonVacuous()"]
  S2["Stage 2: Adversarial Critique\nConcrete examples + Z3 Symbolic AdversaryAttack (--extract-counterexample)"]
  G2["Mechanical Verification Gate\nConfirmAttack() / CheckCandidate() proves every edge case is genuinely possible"]
  S3["Stage 3: Human Confirmation & User Harness\nCLI / witness ui / offline HTML / scoped /review probe sandbox"]
  S4["Stage 4: Versioned Spec Lock & Auth\nspecs/<Name>.locked.json (spec_ir + lineage + optional Ed25519/P-256 sigs)"]
  Bind["Bind Stage\nMechanical contract match (SPEC_DRIFT exit 4)"]
  S5["Stage 5: Backend Lowering\nwitness/backends/ (Dafny primary · WhyML parked · Verus experimental)"]
  S6["Stage 6: Proof Construction\nPluggable ProofSynthesizer + anti-cheat, dafny audit & Bind"]
  S78["Stages 7 & 8: CI, Oracle, Diff & Bundles\n4-part cache · witness oracle · witness diff · 7 fail-closed targets · Sigstore bundles"]

  S0 --> S1 --> G1 --> S2 --> G2 --> S3
  S3 -- "Any rejected\n(bounded redraft + regression gate)" --> S1
  S3 -- "All accepted" --> S4 --> Bind --> S5 --> S6 --> S78
```

### Stage Details
- **Stage 0 — Triage (`witness/triage.py`):** Separates a messy product requirement into pure, narrow-contract **Verifiable Core** components (arithmetic, state transitions, invariants, permissions) versus **Effectful Shell** boundaries (HTTP, databases, retries, UI).
- **Stage 1 — Spec Synthesis & Soundness Gates (`witness/draft.py`, `witness/ontology.py`, `witness/sanity_gate.py`, `witness/syntax_gate.py`):**
  - Translates natural language into a formal specification (with optional `--two-step` ontology extraction that locks algebraic `datatype`s and resolves upfront ambiguities before contract synthesis).
  - Runs deterministic **anti-cheat checks** banning `assume`, `{:axiom}`, `{:verify false}`, `{:only}`, `{:extern}`, `expect`, and `requires false` on Dafny (plus WhyML `assume`/`admit`/`axiom` and Verus `assume(`/`admit(`/`#[verifier::external*]`/`#[verifier::axiom]`).
  - Runs **constructive non-vacuity checks** (`IsVacuous` + Z3 `--extract-counterexample` → `lemma NonVacuous()`) so preconditions cannot silently degenerate to `false`.
- **Stage 2 — Cross-Model Concrete & Symbolic Adversarial Critique (`witness/critique.py`, `witness/symbolic_critique.py`):**
  - **Concrete critique:** proposes concrete `(inputs, output)` edge cases and checks each mechanically against the spec before showing it to the user.
  - **Z3 symbolic critique:** translates critic attack predicates into `lemma AdversaryAttack(...)` with `ensures !(attack_predicate)`, extracts concrete counterexamples via `dafny verify --extract-counterexample`, and constructively re-verifies every extracted witness via `lemma ConfirmAttack()`.
  - **Hybrid mode (`--critique-mode hybrid`):** combines both passes and deduplicates overlapping findings across critics.
- **Stage 3 — Human Confirmation & User Harness (`witness/confirm.py`, `witness/converge.py`, `witness/ui.py`, `witness/review.py`, `witness/review_html.py`, `witness/probe.py`, `witness/presenter.py`, `witness/webhooks.py`):**
  - Surfaces only mechanically verified edge cases in plain English (with thread-safe grounded presenter caching in `presenter.py`), flagging relational non-uniqueness (`check_output_uniqueness` → `"may return"`).
  - Supports **Accept / Reject / Defer**, optional natural-language notes, and **pinning exact outputs** (`p`/`pin` in CLI, checkbox in UI, or `--pin-examples`) into locked `ensures` clauses and `WitnessPinnedExample_N` `{:test}` checks.
  - Rejections trigger bounded redrafts with a deterministic **regression gate** preserving previously accepted examples while excluding rejected ones.
  - Supports multi-stakeholder asynchronous workflows:
    - **Scoped `/review` links** with expiring tokens, blind voting, and an interactive **read-only Z3/Dafny probe sandbox** (`POST /api/review/probe`) so stakeholders can test custom inputs against the candidate contract before voting.
    - **Air-gapped single-file offline HTML decks** (`witness review export --format html`) with zero external network requests and pure-JS SHA-256 checksummed response JSON verified fail-closed on import.
    - **Orchestrator Overview matrix** (owner-only `GET /api/review/overview`) covering stakeholder progress, deferred questions, and side-by-side arbiter conflict resolution.
    - **Opt-in HMAC-SHA256 webhooks** (`WITNESS_WEBHOOK_URL`, `X-Witness-Signature-256`, off by default).
- **Stage 4 — Versioned Spec Lock & Reviewer Auth (`witness/lock.py`, `witness/reviewer_auth.py`):**
  - Writes plain, diffable, content-hashed `specs/<Name>.locked.json` containing the canonical contract, confirmation decisions, serialized typed `spec_ir`, and version lineage (`spec_version`, `previous_spec_hash`, `history[]`). `write_locked_spec()` automatically preserves prior lineage on edits, and `witness spec-history` reports history plus impacted downstream dependents from `depgraph`.
  - Optional per-reviewer cryptographic signatures (Ed25519 / ECDSA P-256 via `witness review sign`) can be verified against a pinned key registry on import (`--reviewer-keys <path> --require-signed`).
- **Bind Stage (`witness/contract_bind.py`):** Mechanically verifies that `.dfy` implementations match the exact locked datatypes, parameters, returns, `requires`, and `ensures` in `specs/<Name>.locked.json` (re-checked on `verify`, `build`, and `bundle`, failing closed with `SPEC_DRIFT` exit `4`). See [`docs/WHAT_VERIFIED_MEANS.md`](WHAT_VERIFIED_MEANS.md) for full guarantees and the Trusted Computing Base.
- **Stage 5 — Typed Spec IR & Backend Lowering (`witness/spec_ir.py`, `witness/backends/`):** Lowers the backend-neutral typed `SpecIR` into target prover syntax (see §3 below).
- **Stage 6 — Pluggable Proof Construction (`witness/implement.py`, `witness/backends/synthesizers.py`):** Iteratively synthesizes an implementation body and helper lemmas until the backend's §0 trust gates (`anti-cheat`, fail-closed `dafny audit`, contract binding) and prover pass. External engines (e.g. DafnyPro, custom LLM loops) plug in via `ProofSynthesizer` / `CandidateCallbackSynthesizer` behind the exact same §0 gates.
- **Stages 7 & 8 — Incremental CI, Oracle, Spec Diff, Host Boundaries & Bundles (`witness/repo_verify.py`, `witness/depgraph.py`, `witness/cache.py`, `witness/fuzz.py`, `witness/oracle.py`, `witness/spec_diff.py`, `witness/clarify.py`, `witness/build.py`, `witness/build_native.py`, `witness/bundle.py`, `witness/statement.py`, `witness/testgen.py`):**
  - **4-part content-addressed cache** `(spec_hash, impl_hash, dep_hash, toolchain_hash)` with topological ordering, transitive local `include "..."` / `depends_on` invalidation (`witness verify --all`), `dafny_binary_fingerprint`, and Tier-1 proof artifact recheck across toolchain bumps.
  - **Honest verdict disambiguation:** failed proofs are tested against a subprocess-isolated contract checker (`fuzz.py`) to separate **`REFUTED`** (real bug with concrete counterexample, exit `1`) from **`UNKNOWN`** (prover/invariant gap, exit `2`), fail-closed **`ERROR`** (exit `3`), and **`SPEC_DRIFT`** (exit `4`).
  - **Verified test oracle (`witness oracle`):** generates (and optionally runs with `--run`) differential (`--mode exact`) and contract (`--mode contract`) suites against existing Python or TS/JS production code, supporting `--cases-jsonl` synthetic input suites.
  - **PR spec diff (`witness diff`):** extracts constructively verified Z3 distinguishing examples (`new_allows`, `old_allows`, `precondition_widened`, `precondition_narrowed`) between two locked specs or against `--git-ref <ref>`.
  - **Verified host-language compilation (`witness build`) & fail-closed boundaries:** refuses cheating, spec-drifted, or unproven code (never passes `--no-verify`) across all **7 targets** (`py`, `ts`, `js`, `go`, `cs`, `rs` + C-ABI `.h`, `java`). Fixed-width 64-bit native targets trap overflow and negative `nat` inputs (C-ABI invokes `std::process::abort()` via `catch_unwind`), and JS/TS traps outside `[Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER]` (`±(2^53 - 1)`) with `RangeError`. Python, JVM bundles, and .NET bundles preserve arbitrary precision. Manifests and build attestations embed structured `trusted_computing_base` metadata.
  - **Signed JVM & .NET Bundles (`witness bundle`, [`docs/BUNDLE_FORMAT.md`](BUNDLE_FORMAT.md)):** packages unmodified Dafny-compiled bytecode (`code.jar` / `code.dll`), `witness-manifest.json`, bytecode purity attestations, optional `triage.json`, optional human-edited **`clarified-requirement.json`** (`witness clarify`, strictly `is_proven: false`), optional signed W-2 mutation scores (`--mutation-check`), and a **Sigstore Bundle v0.3** (`bundle.sigstore.json`).
  - **Witness Statement (`witness statement`):** generates a one-page HTML or Markdown audit memo explicitly distinguishing cryptographically **signed reviewers** from unsigned manifest labels and rendering any bundled `clarified-requirement.json` side-by-side under `HUMAN-EDITED DRAFT · NOT FORMALLY PROVEN`.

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

## 3. Typed Spec IR & Pluggable Verification Backends

`witness/spec_ir.py` provides a JSON-serializable, backend-neutral typed contract IR (`SpecIR`: `IntType`, `NatType`, `BoolType`, `RealType`, `StringType`, `SeqType`, `TupleType`, `NamedType`, datatypes, helpers, and contract clauses) with canonical SHA-256 hashing, conservative cross-prover expression translation, lossless `DraftSpec` adapters, and backend lowerers for **Dafny**, **WhyML**, and **Verus**. `LockedSpec` stores `spec_ir` alongside `spec_text`.

`witness/backends/` wraps prover verification and Stage [6] synthesis behind unified `ProverBackend` and `ProofSynthesizer` interfaces that enforce §0 trust checks before trusting any prover verdict (inspect live with `witness backends [--format json]`):

| Backend | Status | Build Targets (Staggered) | Trust Gates & Capabilities |
|---|---|---|---|
| **Dafny 4.11.0 + Z3 4.12.1** (`dafny`) | `primary` | `py`, `js`, `ts`, `go`, `cs`, `rs`, `java` | Full pipeline, `dafny audit`, contract binding (`SPEC_DRIFT`), Z3 symbolic critique, proof synthesis, `{:test}` export, signed JVM/.NET bundles. |
| **WhyML / Why3** (`whyml`) | `parked` | `()` *(none yet)* | Parked while Dafny-first experience stabilizes; enforces WhyML anti-cheat (`assume`/`admit`/`axiom`/`requires { false }`), contract binding, and fail-closed missing-`why3` handling (exit `3`). |
| **Verus** (`verus`) | `experimental` | `("rs",)` *(intent only)* | IR lowering (`verus! { ... }`) and Verus anti-cheat gate (`assume(`/ `admit(` / `#[verifier::external*]` / `#[verifier::axiom]`); fails closed (exit `3`) when local `verus` binary is absent. |
