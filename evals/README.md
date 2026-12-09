# Witness Verified Intent Benchmark (`evals/`)

Technical guide for contributing reference contracts and adversarial traps to the open **Witness Verified Intent Benchmark** (Apache-2.0).

For the overview, contributor call, and terms, see [witness.obsvra.com/benchmark](https://witness.obsvra.com/benchmark) or email [witness@obsvra.com](mailto:witness@obsvra.com).

---

## Why This Benchmark Exists

Standard code-generation benchmarks measure whether an LLM writes code that passes hand-picked unit tests from an unambiguous prompt. Real engineering specifications rarely start that clean.

This benchmark evaluates whether an autoformalization harness can:

1. **Synthesize a sound formal contract** (`requires` / `ensures` + constructive non-vacuity proof + anti-cheat gate).
2. **Surface hidden ambiguities via concrete edge cases** — genuine places where a plain-English requirement admits two plausible formal interpretations (such as remainder placement in cent splitting, marginal vs. cliff tax brackets, or fee-inclusive overdraft floors).
3. **Converge reliably** when an oracle/developer rejects an unintended behavior.

Every case lives in open source under **Apache License 2.0** as shared public infrastructure for formal specification and verification tooling.

---

## Current Corpus (12 Cases, 23 Planted Traps)

Defined in [`evals/corpus.py`](corpus.py) across four tiers:

| Tier | Case IDs | Focus |
|---|---|---|
| `arithmetic` | `split_payment`, `apply_fee_cap`, `income_tax_brackets`, `loyalty_discount` | Exact integer division, remainders, ceilings, bracket cutoffs |
| `domain_logic` | `pro_rata_refund`, `late_fee_grace`, `transfer_with_min_balance` | Multi-rule business policies and state-transition boundaries |
| `sequences` | `waterfall_withdrawals`, `clamp_sequence`, `running_balance_nonneg` | Recursive helpers, list invariants, balance preservation |
| `frontier` | `permutation_sort`, `stable_sort_pairs` | Quantified relational specs and synthesis stress tests |

Run locally against any configured LLM provider:

```bash
python3 -m evals list
python3 -m evals run --suite synthesis --runner sdk --model gemini-4-neon
python3 -m evals run --suite critique --runner sdk --model gemini-4-hydrogen --critique-mode hybrid
python3 -m evals run --suite converge --runner sdk
```

---

## Target Domains Needed Next

We are especially looking for realistic, non-trivial cases in:

- **Money movement:** settlements, payouts, fee waterfalls, proration, refunds, ledgers, rounding rules.
- **Eligibility & tax rules:** statutory cutoffs, threshold transitions, grace periods, stacked discounts.
- **Access-control & entitlement policy:** role inheritance, tenant isolation, quota/rate limits, delegable permissions.
- **Ambiguous requirements:** plain-English prompts that are genuinely ambiguous even to a formal-methods expert, paired with clear documentation of how you resolved each ambiguity and what competing readings look like.

Targets that read like synthetic puzzle-contest math are less useful than small, sharp domain functions with real edge cases.

---

## Anatomy of an Eval Case

Each entry in [`evals/corpus.py`](corpus.py) is an `EvalCase` combining a plain-English prompt, a reference `DraftSpec` in Dafny (plus experimental Why3 support), deterministic `AmbiguityTrap` matchers, and an optional `OracleSpec`:

```python
EvalCase(
    case_id="apply_fee_cap",
    tier="arithmetic",
    requirement="Compute a transaction fee from requestedFee and cap so the fee never exceeds the cap.",
    reference_spec=DraftSpec(
        method_name="ApplyFeeCap",
        parameters=[
            {"name": "requestedFee", "type": "nat"},
            {"name": "cap", "type": "nat"},
        ],
        return_name="fee",
        return_type="nat",
        requires=[],
        ensures=[
            "fee <= requestedFee",
            "fee <= cap",
            "requestedFee <= cap ==> fee == requestedFee",
            "requestedFee > cap ==> fee == cap",
        ],
    ),
    traps=[
        AmbiguityTrap(
            trap_id="zero_cap_clamps_fee",
            description="When cap == 0 and requestedFee > 0, fee is clamped to 0",
            categories=("A", "B"),
            input_predicate=lambda inp, out: _safe_int(inp.get("cap")) == 0
            and (_safe_int(inp.get("requestedFee")) or 0) > 0,
        ),
    ],
)
```

Before submitting a case, check that its reference spec passes deterministic Dafny soundness gates (`requires` / `ensures` parse cleanly, constructive non-vacuity holds, and no `assume` / `{:axiom}` cheats are used) and run `python3 -m unittest discover -s tests`.

---

## How to Contribute

While core pipeline PRs in `witness/` remain paused ahead of v1.0 (see [`CONTRIBUTING.md`](../CONTRIBUTING.md)), **`evals/` is open to fork-and-PR contributions** gated on automated Dafny soundness checks and maintainer/peer review.

**Human-authored ground truth only:** unreviewed LLM-generated specifications will be closed.

1. *(Optional)* Open a [GitHub Issue](https://github.com/obsvra/witness/issues) or email **[witness@obsvra.com](mailto:witness@obsvra.com)** (with a line on your background and an optional sample spec or repository) if you'd like to coordinate target domains or volunteer as a peer reviewer.
2. Fork the repository and open a PR directly under `evals/` adding new `EvalCase` definitions, sharpening `AmbiguityTrap` predicates, reviewing submitted contracts, or flagging unrealistic benchmark cases — making sure Dafny soundness checks and `python3 -m unittest discover -s tests` pass.
3. All merged contributions are licensed under **Apache-2.0**, unpaid for now, and publicly credited in the contributor list below.

---

## Contributors & Reviewers

| Contributor | Focus / Domain | Role |
|---|---|---|
| Kevin Krom ([Obsvra](https://obsvra.com)) | Initial 12-case corpus, financial/ledger specs | Author & Maintainer |
