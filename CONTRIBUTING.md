# Contributing to Witness

Thank you for your interest in **Witness**!

Witness is free and open-source software licensed under the **Apache License 2.0**, developed and maintained by **Kevin Krom / [Obsvra](https://obsvra.com)**.

## Current Contribution Policy (v0.x Alpha)

- **Verified Intent Benchmark (`evals/`): Open to Pull Requests (Gated on Review).**
  We are actively expanding our open Apache-2.0 evaluation library with formal-methods practitioners (Dafny, Why3, F*, Lean, Rocq/Coq, Isabelle, TLA+, or similar) — writing reference contracts, reviewing ground-truth specs, and auditing whether evaluation targets reflect real-world ambiguity.
  - Submit fork-and-PR contributions directly under `evals/` (human-authored ground truth only; gated on deterministic Dafny soundness checks and maintainer/peer review). See [`evals/README.md`](evals/README.md) for the schema, examples, and checklist, and [witness.obsvra.com/benchmark](https://witness.obsvra.com/benchmark) for the overview and terms.
  - Open a [GitHub Issue](https://github.com/obsvra/witness/issues) or email [witness@obsvra.com](mailto:witness@obsvra.com) (with a line on your background and an optional sample spec or repository) if you'd like to coordinate domains or volunteer as a peer reviewer.

- **Core Pipeline (`witness/`): Paused Ahead of v1.0.**
  While the core pipeline architecture and pluggable prover backend interfaces are stabilizing toward **v1.0**, we are **not accepting unsolicited pull requests against core compiler/harness internals**. Community feedback there is still very welcome via GitHub:
  - **Bug reports & verification edge cases:** Open a [GitHub Issue](https://github.com/obsvra/witness/issues) with the requirement prompt, `.dfy` output (if applicable), and toolchain version.
  - **Soundness or backend discussions:** Share ideas (such as Verus, Kani, Lean 4, or additional host-language targets) in GitHub Issues or Discussions.
  - **Forks & derivative works:** You are always welcome to fork and build on Witness freely under the Apache-2.0 license.
