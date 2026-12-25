<img src="docs/assets/witness-logo.svg" width="96" height="96" alt="Witness logo">

# Witness

**Plain English in → verified test oracle (or importable production code) + boundary tests + incremental CI gate out.**

Witness is an open-source (**Apache-2.0**) autoformalization and adversarial specification-confirmation harness developed by **Kevin Krom / [Obsvra](https://obsvra.com)**.

Instead of asking developers to read or write formal Dafny specifications, Witness treats LLMs as untrusted, swappable proposal generators behind deterministic theorem-prover gates (**Dafny 4.11 + Z3 4.12** — see [`docs/WHAT_VERIFIED_MEANS.md`](docs/WHAT_VERIFIED_MEANS.md) for formal guarantees and the Trusted Computing Base):

1. Drafts a formal contract and enforces deterministic **anti-cheat** (`assume`/`{:axiom}`/`requires false` banned, fail-closed `dafny audit`) and **constructive non-vacuity** checks.
2. Runs **concrete + Z3 symbolic adversarial critique** to surface concrete, mechanically verified `(input, output)` edge cases.
3. Walks you through a **2-minute plain-English interview** (in the terminal or the local web UI `witness ui`), automatically redrafting and regression-checking against your feedback until your intent converges. *(The interview questions often expose ambiguity in the original requirement; many users find it worth updating their written requirement afterwards.)*
4. Locks the confirmed contract (`specs/<Name>.locked.json`), synthesizes an implementation mechanically bound to that locked contract (**Bind** stage, rejecting `SPEC_DRIFT` on divergence), and compiles **clean, deterministic host modules** for **Python, TypeScript/JS, Rust (+ C-ABI `.h`), C# (.NET), Go, and Java 17+** — ideal as a **verified test oracle** to check your existing production code in CI (with zero rewrite) or to ship directly as production code.

<p align="center">
  <img src="docs/assets/witness-hero.gif" alt="Witness 42-second walkthrough: plain English banking overdraft rule -> Z3 edge-case interview -> 1-attempt Dafny proof -> 6 compiled languages -> 0.00s cached CI" width="100%">
</p>

*42-second walkthrough: plain English rule → Z3 catches a hidden overdrawn-deposit lockout bug → 1-attempt proof → 6 compiled host languages → `0.00s` cached local CI ([download 1280×720 HD MP4](docs/assets/witness-hero.mp4)).*

---

## Quickstart (2 Minutes)

### 1. Install Witness and the pinned verifier toolchain
```bash
pip install -e .
./scripts/install-toolchain.sh
```

`install-toolchain.sh` downloads the exact pinned **Dafny 4.11.0 + Z3 4.12.1** toolchain declared in [`witness-toolchain.lock`](witness-toolchain.lock) into `.toolchain/`.

### 2. Configure any supported LLM provider
```bash
cp .env.example .env
```

Witness is **provider-agnostic** — configure **Google Gemini**, **Anthropic**, **OpenAI**, **OpenRouter**, **Amazon Bedrock**, or **local models (Ollama, LM Studio, vLLM, llama.cpp, MLX)**, and freely mix model families across drafting and adversarial critique:

```dotenv
# Example: Gemini Developer API
GOOGLE_API_KEY=your-key-here
WITNESS_STAGE1_MODEL=gemini-4-neon
WITNESS_STAGE2_MODEL=gemini-4-hydrogen
WITNESS_STAGE6_MODEL=gemini-4-neon
WITNESS_STAGE2_THINKING_BUDGET=1024
```

Or run on **Amazon Bedrock** with a zero-dependency Bedrock API key (`AWS_BEARER_TOKEN_BEDROCK`) or AWS IAM/SSO (`pip install 'witness-verify[bedrock]'`):

```dotenv
# Example: Amazon Bedrock (Converse API)
AWS_BEARER_TOKEN_BEDROCK=your-bedrock-api-key
AWS_REGION=us-east-1
WITNESS_STAGE1_MODEL=us.anthropic.claude-sonnet-4-5-20250929-v1:0
WITNESS_STAGE2_MODEL=us.anthropic.claude-haiku-4-5-20251001-v1:0
WITNESS_STAGE6_MODEL=us.anthropic.claude-sonnet-4-5-20250929-v1:0
```

Or run **100% locally** with Ollama (`http://localhost:11434/v1` by default, or any OpenAI-compatible server via `WITNESS_LOCAL_BASE_URL`):

```dotenv
# Example: Local Ollama (uses response_format: json_schema by default)
WITNESS_STAGE1_MODEL=ollama/qwen3-coder:32b
WITNESS_STAGE2_MODEL=ollama/qwen3:14b
WITNESS_STAGE6_MODEL=ollama/qwen3-coder:32b
```

*(Provider routing is inferred automatically from the model slug: `gemini-*`, `claude-*`, `gpt-*`/`o1*`/`o3*`/`o4*`, `bedrock/*` or `us.anthropic.*`/`amazon.nova-*`/`meta.*`, `ollama/*` or `local/*`, or `org/model` for OpenRouter.)*

### 3. Launch the Studio or Use Witness as a Verified Test Oracle
Most teams do not want to replace existing production code with generated code just to get formal guarantees — and you don't have to. Confirm a spec once, prove the implementation, and run the compiled module as a **verified test oracle** against your existing Python/TypeScript/native implementation in CI (pairing cleanly with deterministic synthetic data generators such as SpiceGrinder; zero production rewrite required).

Launch the local studio:
```bash
witness ui
```

Or run the full pipeline directly from the CLI:
```bash
witness draft \
  "Split a payment of N cents evenly across k recipients so no money is lost and no one is shorted." \
  --critique-mode hybrid \
  --export-tests \
  --build-target py
```

Then generate and run a verified oracle suite against your existing implementation (`--mode exact` or `--mode contract` for relational specs with multiple valid outputs, supporting `--cases-jsonl` synthetic input suites):
```bash
witness oracle src/split_payment.dfy \
  --sut app/billing.py:split_payment \
  --spec specs/SplitPayment.locked.json \
  --mode contract \
  --target py \
  --run
```

*(Prefer importing the compiled verified implementation directly in production instead? Use it just like any standard Python or TypeScript package — see the targets below.)*

---

## One Verified Proof → Seven Host-Language Targets

`witness build` runs anti-cheat checks and full Dafny verification (**never `--no-verify`**) before emitting clean, idiomatic host-language packages — including **algebraic `datatype`s** (enums, records, tagged sums) and **tuples**. Fixed-width native targets (`go`, `cs`, `rs` + C-ABI `abort()`, `java`) fail closed on signed 64-bit overflow and negative `nat` inputs; JS/TS wrappers fail closed with `RangeError` outside `[Number.MIN_SAFE_INTEGER, Number.MAX_SAFE_INTEGER]`; Python, JVM bundles, and .NET bundles preserve arbitrary precision. Every manifest and signed build attestation embeds machine-readable `trusted_computing_base` metadata (see [`docs/WHAT_VERIFIED_MEANS.md`](docs/WHAT_VERIFIED_MEANS.md)):

| Target | Command | Output | Runtime / Dependencies |
|---|---|---|---|
| **Python** | `witness build src/post_transaction.dfy --target py` | `dist/verified/post_transaction.py` | Plain Python (`int`, `bool`, `str`, `list`, `tuple`, `Enum`, `@dataclass`) |
| **TypeScript / JS** | `witness build src/post_transaction.dfy --target ts` | `dist/verified/post_transaction.mjs` + `.d.ts` | Zero-dependency Node.js ESM (bundled `BigInt` Euclidean shim) |
| **Rust (+ C-ABI)** | `witness build src/post_transaction.dfy --target rs` | Cargo crate `dist/verified/post_transaction_rs/` + `post_transaction.h` | Native `i64`/`bool`/`String`/`Vec`/`enum`/`struct` + `cdylib` C header |
| **C# / .NET** | `witness build src/post_transaction.dfy --target cs` | `.csproj` library `dist/verified/post_transaction_cs/` | Zero-NuGet `.NET` (`long`, ValueTuples, `enum`, `record`) |
| **Go** | `witness build src/post_transaction.dfy --target go` | Self-contained module `dist/verified/post_transaction_go/` | Native `int64`, multiple returns `(bool, int64)`, typed enums & structs |
| **Java 17+** | `witness build src/post_transaction.dfy --target java` | Maven project `dist/verified/post_transaction_java/` | Zero-dependency JDK 17+ (`long`, `record` tuples, `enum`, `sealed interface`) |

Example — calling the verified banking overdraft rule (`src/post_transaction.dfy`) in Python, TypeScript, and C:

```python
from dist.verified.post_transaction import post_transaction
ok, new_balance = post_transaction(1000, -2001)  # -> (True, -2001)
```

```ts
import { postTransaction } from "./dist/verified/post_transaction.mjs";
const [ok, newBalance] = postTransaction(1000, -2001); // -> [true, -2001]
```

```c
#include "post_transaction.h"
PostTransactionResult r = witness_post_transaction(1000, -2001); // r.item_0 == true, r.item_1 == -2001
```

---

## CLI Reference

| Command | What it does |
|---|---|
| `witness ui [--port 7860] [--no-open]` | Zero-dependency local web UI (`127.0.0.1`) for interactive adversarial interviews (Accept/Reject edge-case cards) and the incremental repo verification dashboard. |
| `witness triage "<feature spec>"` | **Stage 0:** Separates a messy requirement into pure **Verifiable Core** components vs. **Effectful Shell** boundaries. |
| `witness draft "<requirement>"` | **Stages 1–6:** Closed-loop draft, soundness gates, concrete/Z3 symbolic critique (`--critique-mode hybrid`), interactive confirmation/redraft (`p` pins an accepted exact output into locked `ensures`), spec lock, proof synthesis, optional `--two-step`, `--pin-examples`, `--export-tests`, `--build-target`. |
| `witness oracle <file.dfy> --sut <target> [--mode exact\|contract] [--target py\|ts] [--cases-jsonl <path>] [--run]` | Generates (and optionally executes) a differential or contract-checking test suite comparing an existing production function against a verified Witness oracle. |
| `witness diff <old> <new> [--git-ref <ref>] [--format text\|markdown\|json]` | Extracts constructively verified Z3 distinguishing examples (`new_allows`, `old_allows`, `precondition_widened`, `precondition_narrowed`) between two locked specs for PR review. |
| `witness batch <create\|add\|list\|status\|run\|retry\|submit\|collect>` | Manages durable asynchronous multi-requirement verification batches and cloud batch waves. |
| `witness review <export\|import\|sign\|link\|tokens\|resolve>` | Exports/imports portable JSON packets or zero-dependency offline single-file HTML review decks (`--format html`, SHA-256 checksummed response JSON), signs/verifies per-reviewer Ed25519 or ECDSA P-256 decision packets (`sign`, `--reviewer-keys --require-signed`), and manages scoped expiring `/review` web links. |
| `witness spec-history <spec.locked.json> [--format text\|json]` | Displays versioned locked-spec lineage (`spec_version`, `previous_spec_hash`, `history[]`), cryptographic reviewer signatures, and impacted downstream dependents. |
| `witness backends [--format text\|json]` | Lists registered prover backends (`dafny` primary with all 7 targets, `whyml` parked, `verus` experimental IR lowering + §0 trust gate) and pluggable Stage [6] proof synthesizers backed by the typed `SpecIR`. |
| `witness verify <file.dfy> [--spec specs/<Name>.locked.json]` | Verifies with a content-addressed cache and disambiguates failures into `REFUTED` (concrete counterexample, exit `1`) vs. `UNKNOWN` (prover gap, exit `2`). |
| `witness verify --all [--manifest witness.toml] [--format text\|markdown\|json]` | **Incremental repo/CI gate:** verifies all functions in topological order with `depgraph` transitive invalidation; unchanged functions hit cache in `0.00s` with zero LLM calls. |
| `witness build <file.dfy> --target py\|js\|ts\|go\|cs\|rs\|java [--signing-key <pem>]` | Anti-cheat check + full proof verification + idiomatic host-language package export, with optional Sigstore v0.3 build provenance (`witness attest-verify`). |
| `witness bundle <files...> --runtime jvm\|dotnet --out <dir> --signing-key <pem> [--mutation-check]` | Emits a **Verified JVM or .NET Bundle v1** (`code.jar` / `code.dll` + `witness-manifest.json` + Sigstore v0.3 `bundle.sigstore.json` + optional `triage.json`), `cosign`-verifiable with purity attestations, `pre*`/`post*` checkers, and optional signed W-2 mutation scores — see [`docs/BUNDLE_FORMAT.md`](docs/BUNDLE_FORMAT.md). |
| `witness mutate <file.dfy> [--spec specs/<Name>.locked.json] [--mode impl\|spec\|both]` | Deterministically measures **Spec Tightness** (impl mutants killed by Dafny) and **Testimony Coverage** (spec boundary mutants killed by confirmed interview examples), synthesizing concrete Z3 distinguishing inputs for survivors. |
| `witness statement <bundle_or_attestation> [--public-key <pub.pem>] [--format html\|md]` | Generates a one-page print-ready **Witness Statement** audit memo covering proven contracts, confirmed human edge-case decisions, excluded effectful shell (`triage.json`), optional human-clarified requirement draft (`clarified-requirement.json`), purity scan, SHA-256 digests, and `cosign` re-verification commands. |
| `witness clarify <locked_specs...> [--out clarified-requirement.json] [--author <name>]` | Drafts an optional editable prose summary from locked specs (`is_proven: false`) that can be signed into a bundle via `witness bundle --clarified-requirement`. |
| `witness testgen <file.dfy> [--spec specs/<Name>.locked.json] [--mode Block\|Path\|InlinedBlock]` | Exports a standalone Dafny `{:test}` boundary test suite (including `WitnessPinnedExample_N` tests for pinned confirmed examples). |

---

## Incremental CI Gate

A ready-to-use GitHub Actions workflow lives at [`.github/workflows/witness-verify.yml`](.github/workflows/witness-verify.yml). Once specs are locked, CI runs **100% locally with zero LLM calls** using the 4-part cache `(spec_hash, impl_hash, dep_hash, toolchain_hash)` and fail-closed exit codes:

- `0` — `VERIFIED` (bound to locked spec, anti-cheat & `dafny audit` clean, proven by Dafny/Z3)
- `1` — `REFUTED` (concrete counterexample found — blocks merge)
- `2` — `UNKNOWN` (prover gap — blocks merge conservatively)
- `3` — `ERROR` (verification harness or toolchain error — blocks merge)
- `4` — `SPEC_DRIFT` (`.dfy` contract diverged from `specs/<Name>.locked.json` — blocks merge)

### Confirmation Logging (Opt-In, Zero Telemetry)

Witness executes **100% locally with zero central telemetry**. Interview decisions are **not** logged or transmitted by default (`WITNESS_LOG_CONFIRMATIONS=false`). To record accepted/rejected edge-case decisions (method name, finding, verdict, and optional note) locally for your own evals or auditing, opt in with `WITNESS_LOG_CONFIRMATIONS=true` (appends to `.witness-logs/confirmations.jsonl` with a one-line notice printed to stderr). Any sharing of evaluation cases or results is strictly user-initiated.

---

## Reproducible Cross-Model Evals (`evals/`)

Benchmark synthesis pass rates, concrete/Z3 symbolic critique precision & planted-trap recall (23 deterministic traps across 12 curated cases), and simulated-human oracle convergence:

```bash
python3 -m evals list
python3 -m evals run --suite critique --runner sdk --model gemini-4-hydrogen --critique-mode symbolic
```

Measured baseline on the 12-case corpus:
- **Synthesis (`gemini-4-neon`):** **100.0%** first-pass (12/12, including relational `stable_sort_pairs`), 0 anti-cheat/vacuity failures.
- **Adversarial Critique (`gemini-4-hydrogen`):** 100.0% gate precision / 95.7% recall (`concrete`), 86.2% precision / 95.7% recall (`symbolic`), **100.0% combined recall (23/23 planted traps)** in `hybrid` mode.
- **Oracle Convergence:** **100.0%** (2/2), automatically detecting and redrafting cliff-vs-marginal tax ambiguity in 2 rounds.
- **Weak-Proposer Gate Stress Test (`ollama/bonsai-8b:latest`, 1.2 GB Q2_0):** Passed `response_format: json_schema` in `34.29s`, hallucinated `nat<int>` and English prose in `ensures`, and was stopped deterministically in `3.25s` by Dafny 4.11 before reaching critique or locking — see [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md#21-empirical-stress-test-soundness-under-weak-proposers).

*Formal-methods experts (Dafny, Why3, F\*, Lean, Rocq/Coq, Isabelle, TLA+):* help expand this Apache-2.0 benchmark — see [`evals/README.md`](evals/README.md) and [witness.obsvra.com/benchmark](https://witness.obsvra.com/benchmark).

![Hybrid concrete + Z3 symbolic critique reaches 100% trap recall](docs/assets/chart_01_critique_recall_and_gate.png)

![100% first-pass sound formalization with zero cheats or vacuous specs](docs/assets/chart_02_synthesis_by_tier.png)

![One-time 2-minute interview; $0.00 incremental local CI forever](docs/assets/chart_03_economics_and_ci.png)

---

## Documentation & Policies

- [`docs/COOKBOOK.md`](docs/COOKBOOK.md) — Copy-paste recipes: verified test oracle, air-gapped signed signoff, PR spec diffs, and signed JVM/.NET bundles.
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — Pipeline stages, soundness gates, Bind stage, User Harness, typed Spec IR, pluggable backends, and incremental caching.
- [`docs/WHAT_VERIFIED_MEANS.md`](docs/WHAT_VERIFIED_MEANS.md) — Guarantee scope, Trusted Computing Base (TCB), and fail-closed CI exit codes.
- [`docs/BUNDLE_FORMAT.md`](docs/BUNDLE_FORMAT.md) — Open standard specification for Verified Bundles (JVM & .NET) and build provenance attestations (Sigstore v0.3 + in-toto v1 + JSON Schemas in [`schemas/`](schemas/)).
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — Current contribution policy (PRs open for `evals/` gated on review; core `witness/` PRs paused while backend interfaces stabilize toward v1.0).
- [`SECURITY.md`](SECURITY.md) — Threat model and vulnerability disclosure policy.
- [`LICENSE`](LICENSE) — Apache License 2.0 (Copyright 2026 Obsvra / Kevin Krom).
