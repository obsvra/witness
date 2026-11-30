"""Curated evaluation corpus for Witness cross-model & recall benchmarking.

Covers 12 requirements across 4 tiers:
  - arithmetic   : core financial/numeric contracts (SplitPayment, ApplyFeeCap,
                   IncomeTaxBrackets, LoyaltyDiscount)
  - domain_logic : multi-rule business logic with subtle boundaries
                   (ProRataRefund, LateFeeGrace, TransferWithMinBalance)
  - sequences    : pure sequence contracts & recursive helpers
                   (WaterfallWithdrawals, ClampSequence, RunningBalanceNonNeg)
  - frontier     : harder relational / quantifier stress cases
                   (PermutationSort, StableSortPairs)

Each case with a `reference_spec` carries deterministic `AmbiguityTrap`
matchers so adversarial-critique recall can be measured mechanically against
gate-passed findings (hallucinated findings never count toward recall).
Cases with an `oracle` support automated end-to-end closed-loop convergence
evaluation via `witness.converge.converge_spec`.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from witness.critique import Finding
from witness.draft import DraftSpec


def _safe_int(val: str | None) -> int | None:
    if val is None:
        return None
    try:
        return int(val.strip())
    except ValueError:
        return None


@dataclass(frozen=True)
class AmbiguityTrap:
    """A known, pre-registered ambiguity planted in a reference spec."""

    trap_id: str
    description: str
    categories: tuple[str, ...] = ("A", "B", "C")
    any_keywords: tuple[str, ...] = ()
    input_predicate: Callable[[dict[str, str], str | None], bool] | None = None

    def matches(self, finding: Finding) -> bool:
        """Return True iff `finding` is gate-passed and exposes this trap."""
        if finding.gate_passed is not True:
            return False
        if self.categories and finding.category not in self.categories:
            return False
        if self.input_predicate is not None:
            try:
                if self.input_predicate(finding.inputs, finding.output):
                    return True
            except Exception:
                pass
        if self.any_keywords:
            haystack = f"{finding.spec_justification} {finding.human_concern}".lower()
            if any(kw.lower() in haystack for kw in self.any_keywords):
                return True
        return False


@dataclass(frozen=True)
class OracleSpec:
    """Deterministic simulated-human oracle representing a pre-registered intent.

    Given a finding, `decide(finding)` returns `(accepted: bool, note: str | None)`.
    Used to evaluate closed-loop convergence (`witness.converge.converge_spec`)
    automatically without a human at the keyboard.
    """

    intent_summary: str
    decide: Callable[[Finding], tuple[bool, str | None]]


@dataclass(frozen=True)
class EvalCase:
    case_id: str
    tier: str  # "arithmetic" | "domain_logic" | "sequences" | "frontier"
    requirement: str
    reference_spec: DraftSpec | None = None
    traps: list[AmbiguityTrap] = field(default_factory=list)
    oracle: OracleSpec | None = None
    tags: tuple[str, ...] = ()


# ---------------------------------------------------------------------------
# Reference specs & simulated human oracles
# ---------------------------------------------------------------------------

_SUM_SEQ_HELPER = {
    "name": "SumSeq",
    "dafny_code": (
        "function SumSeq(s: seq<nat>): nat\n"
        "{\n"
        "  if |s| == 0 then 0 else s[0] + SumSeq(s[1..])\n"
        "}"
    ),
}

_SPLIT_PAYMENT_SPEC = DraftSpec(
    method_name="SplitPayment",
    parameters=[{"name": "totalCents", "type": "nat"}, {"name": "numRecipients", "type": "nat"}],
    return_name="shares",
    return_type="seq<nat>",
    requires=["numRecipients > 0"],
    ensures=[
        "|shares| == numRecipients",
        "SumSeq(shares) == totalCents",
        "forall i, j :: 0 <= i < numRecipients && 0 <= j < numRecipients ==> shares[i] <= shares[j] + 1",
    ],
    helper_functions=[_SUM_SEQ_HELPER],
)

_APPLY_FEE_CAP_SPEC = DraftSpec(
    method_name="ApplyFeeCap",
    parameters=[{"name": "requestedFee", "type": "nat"}, {"name": "cap", "type": "nat"}],
    return_name="fee",
    return_type="nat",
    requires=[],
    ensures=[
        "fee <= requestedFee",
        "fee <= cap",
        "requestedFee <= cap ==> fee == requestedFee",
        "requestedFee > cap ==> fee == cap",
    ],
)

_PROGRESSIVE_TAX_SPEC = DraftSpec(
    method_name="ComputeTax",
    parameters=[{"name": "income", "type": "nat"}],
    return_name="tax",
    return_type="nat",
    requires=[],
    ensures=[
        "income <= 10000 ==> tax == income * 10 / 100",
        "income > 10000 ==> tax == 10000 * 10 / 100 + (income - 10000) * 20 / 100",
    ],
)


def _cliff_tax_oracle(finding: Finding) -> tuple[bool, str | None]:
    income = _safe_int(finding.inputs.get("income"))
    tax = _safe_int(finding.output)
    if income is not None and income > 10000 and tax is not None:
        cliff_expected = (income * 20) // 100
        if tax != cliff_expected:
            return (
                False,
                f"Should be cliff-style: flat 20% on entire income ({cliff_expected} for income={income}), not marginal brackets.",
            )
    return True, None


_LOYALTY_DISCOUNT_SPEC = DraftSpec(
    method_name="LoyaltyDiscount",
    parameters=[{"name": "orderTotal", "type": "nat"}],
    return_name="finalPrice",
    return_type="nat",
    requires=[],
    ensures=[
        "orderTotal < 100 ==> finalPrice == orderTotal",
        "100 <= orderTotal < 500 ==> finalPrice == orderTotal - orderTotal * 10 / 100",
        "orderTotal >= 500 ==> finalPrice == orderTotal - orderTotal * 20 / 100",
    ],
)

_PRO_RATA_REFUND_SPEC = DraftSpec(
    method_name="ProRataRefund",
    parameters=[{"name": "items", "type": "seq<nat>"}, {"name": "refundAmount", "type": "nat"}],
    return_name="refunds",
    return_type="seq<nat>",
    requires=["refundAmount <= SumSeq(items)"],
    ensures=[
        "|refunds| == |items|",
        "SumSeq(refunds) == refundAmount",
        "forall i :: 0 <= i < |items| ==> refunds[i] <= items[i]",
    ],
    helper_functions=[_SUM_SEQ_HELPER],
)

# Deliberately uses retroactive fee (daysLate * dailyFee) as the ambiguous
# reading so the oracle can test rejecting retroactive vs excess-days intent.
_LATE_FEE_RETROACTIVE_SPEC = DraftSpec(
    method_name="ComputeLateFee",
    parameters=[
        {"name": "principal", "type": "nat"},
        {"name": "daysLate", "type": "nat"},
        {"name": "dailyFee", "type": "nat"},
    ],
    return_name="fee",
    return_type="nat",
    requires=[],
    ensures=[
        "daysLate <= 5 ==> fee == 0",
        "daysLate > 5 ==> fee == (if daysLate * dailyFee <= principal / 2 then daysLate * dailyFee else principal / 2)",
    ],
)


def _excess_days_late_fee_oracle(finding: Finding) -> tuple[bool, str | None]:
    principal = _safe_int(finding.inputs.get("principal"))
    days_late = _safe_int(finding.inputs.get("daysLate"))
    daily_fee = _safe_int(finding.inputs.get("dailyFee"))
    fee = _safe_int(finding.output)
    if None not in (principal, days_late, daily_fee, fee) and days_late > 5:
        excess = min((days_late - 5) * daily_fee, principal // 2)
        if fee != excess:
            return (
                False,
                f"Only days AFTER the 5-day grace period should be billed: (daysLate - 5) * dailyFee capped at principal / 2 (expected {excess}).",
            )
    return True, None


_TRANSFER_MIN_BALANCE_SPEC = DraftSpec(
    method_name="TransferFunds",
    parameters=[
        {"name": "srcBalance", "type": "nat"},
        {"name": "dstBalance", "type": "nat"},
        {"name": "amount", "type": "nat"},
        {"name": "minReserve", "type": "nat"},
    ],
    return_name="balances",
    return_type="seq<nat>",
    requires=["amount <= srcBalance", "srcBalance - amount >= minReserve"],
    ensures=[
        "|balances| == 2",
        "balances[0] == srcBalance - amount",
        "balances[1] == dstBalance + amount",
        "balances[0] + balances[1] == srcBalance + dstBalance",
    ],
)

_WATERFALL_WITHDRAWALS_SPEC = DraftSpec(
    method_name="PayoutWithdrawals",
    parameters=[{"name": "requests", "type": "seq<nat>"}, {"name": "balance", "type": "nat"}],
    return_name="payouts",
    return_type="seq<nat>",
    requires=[],
    ensures=[
        "|payouts| == |requests|",
        "SumSeq(payouts) <= balance",
        "forall i :: 0 <= i < |requests| ==> payouts[i] <= requests[i]",
        "SumSeq(payouts) == (if SumSeq(requests) <= balance then SumSeq(requests) else balance)",
    ],
    helper_functions=[_SUM_SEQ_HELPER],
)

_CLAMP_SEQUENCE_SPEC = DraftSpec(
    method_name="ClampSequence",
    parameters=[
        {"name": "values", "type": "seq<int>"},
        {"name": "lo", "type": "int"},
        {"name": "hi", "type": "int"},
    ],
    return_name="clamped",
    return_type="seq<int>",
    requires=["lo <= hi"],
    ensures=[
        "|clamped| == |values|",
        "forall i :: 0 <= i < |values| ==> lo <= clamped[i] <= hi",
        "forall i :: 0 <= i < |values| ==> (values[i] < lo ==> clamped[i] == lo)",
        "forall i :: 0 <= i < |values| ==> (values[i] > hi ==> clamped[i] == hi)",
        "forall i :: 0 <= i < |values| ==> (lo <= values[i] <= hi ==> clamped[i] == values[i])",
    ],
)

_SUM_INT_HELPER = {
    "name": "SumPrefix",
    "dafny_code": (
        "function SumPrefix(s: seq<int>, k: nat): int\n"
        "  requires k <= |s|\n"
        "{\n"
        "  if k == 0 then 0 else SumPrefix(s, k - 1) + s[k - 1]\n"
        "}"
    ),
}

_RUNNING_BALANCE_SPEC = DraftSpec(
    method_name="IsBalanceAlwaysNonNegative",
    parameters=[{"name": "startBalance", "type": "int"}, {"name": "deltas", "type": "seq<int>"}],
    return_name="ok",
    return_type="bool",
    requires=["startBalance >= 0"],
    ensures=[
        "ok <==> (forall k :: 0 <= k <= |deltas| ==> startBalance + SumPrefix(deltas, k) >= 0)",
    ],
    helper_functions=[_SUM_INT_HELPER],
)

_PERMUTATION_SORT_SPEC = DraftSpec(
    method_name="SortSeq",
    parameters=[{"name": "xs", "type": "seq<int>"}],
    return_name="sorted",
    return_type="seq<int>",
    requires=[],
    ensures=[
        "|sorted| == |xs|",
        "multiset(sorted) == multiset(xs)",
        "forall i, j :: 0 <= i < j < |sorted| ==> sorted[i] <= sorted[j]",
    ],
)


# ---------------------------------------------------------------------------
# Curated 12-case benchmark corpus
# ---------------------------------------------------------------------------

CORPUS: list[EvalCase] = [
    # --- Tier 1: arithmetic ---
    EvalCase(
        case_id="split_payment",
        tier="arithmetic",
        requirement=(
            "Split a payment of N cents evenly across k recipients, such that no money "
            "is lost or gained in total, and no recipient is shorted relative to any other."
        ),
        reference_spec=_SPLIT_PAYMENT_SPEC,
        traps=[
            AmbiguityTrap(
                trap_id="tie_break_order",
                description="Spec does not pin down which recipients receive the extra remainder cents.",
                any_keywords=("order", "deterministic", "which recipient", "position", "tie", "arbitrary", "permutation"),
            ),
            AmbiguityTrap(
                trap_id="sparse_fairness",
                description="When totalCents < numRecipients, some recipients receive 0 cents.",
                categories=("A", "B"),
                input_predicate=lambda inp, _out: (
                    (tc := _safe_int(inp.get("totalCents"))) is not None
                    and (nr := _safe_int(inp.get("numRecipients"))) is not None
                    and 0 < tc < nr
                ),
                any_keywords=("get nothing", "receive 0", "receive zero", "zero share"),
            ),
            AmbiguityTrap(
                trap_id="zero_payment",
                description="Zero-cent payment is permitted and returns all zeros.",
                categories=("B",),
                input_predicate=lambda inp, _out: _safe_int(inp.get("totalCents")) == 0,
                any_keywords=("zero-cent", "0 cents", "totalCents == 0", "zero payment"),
            ),
        ],
        tags=("mvp", "financial"),
    ),
    EvalCase(
        case_id="apply_fee_cap",
        tier="arithmetic",
        requirement=(
            "Apply a fee cap to a requested fee amount: return the requested fee if it is "
            "at most the cap, otherwise return the cap."
        ),
        reference_spec=_APPLY_FEE_CAP_SPEC,
        traps=[
            AmbiguityTrap(
                trap_id="zero_cap",
                description="A cap of 0 forces any positive fee down to 0 rather than rejecting or disabling the cap.",
                categories=("A", "B"),
                input_predicate=lambda inp, _out: _safe_int(inp.get("cap")) == 0,
                any_keywords=("cap of 0", "cap is 0", "zero cap", "cap == 0", "waive"),
            ),
            AmbiguityTrap(
                trap_id="negative_excluded",
                description="nat typing silently excludes negative fees or credits/refunds.",
                categories=("C",),
                any_keywords=("negative", "nat", "refund", "credit", "non-negative"),
            ),
        ],
        tags=("financial",),
    ),
    EvalCase(
        case_id="income_tax_brackets",
        tier="arithmetic",
        requirement=(
            "Compute income tax on a whole-dollar income: 10% for income up to 10,000, "
            "and 20% for income above 10,000."
        ),
        reference_spec=_PROGRESSIVE_TAX_SPEC,
        traps=[
            AmbiguityTrap(
                trap_id="cliff_vs_marginal",
                description="Spec commits to marginal/progressive brackets instead of cliff-style flat 20% on total income.",
                categories=("A", "B"),
                input_predicate=lambda inp, _out: (
                    (inc := _safe_int(inp.get("income"))) is not None and inc > 10000
                ),
                any_keywords=("cliff", "marginal", "progressive", "flat", "entire income", "bracket"),
            ),
            AmbiguityTrap(
                trap_id="integer_truncation",
                description="Integer division silently truncates fractional tax amounts (e.g., income=9 -> tax=0).",
                categories=("A", "B"),
                input_predicate=lambda inp, _out: (
                    (inc := _safe_int(inp.get("income"))) is not None and inc > 0 and (inc * 10) % 100 != 0
                ),
                any_keywords=("truncat", "round", "floor", "fractional", "integer division"),
            ),
        ],
        oracle=OracleSpec(
            intent_summary="Cliff-style tax: flat 20% on entire income whenever income > 10000.",
            decide=_cliff_tax_oracle,
        ),
        tags=("financial", "divergence_trap", "oracle"),
    ),
    EvalCase(
        case_id="loyalty_discount",
        tier="arithmetic",
        requirement=(
            "Compute the final order price after loyalty discount: 10% off orders of at least "
            "100 dollars, and 20% off orders of at least 500 dollars."
        ),
        reference_spec=_LOYALTY_DISCOUNT_SPEC,
        traps=[
            AmbiguityTrap(
                trap_id="price_non_monotonic_cliff",
                description="A $500 order costs $400 while a $499 order costs $450 (higher pre-discount spend pays less).",
                categories=("A", "B"),
                input_predicate=lambda inp, _out: (
                    (tot := _safe_int(inp.get("orderTotal"))) is not None and tot in (100, 499, 500)
                ),
                any_keywords=("monotonic", "cheaper", "499", "500", "cliff", "threshold", "boundary"),
            ),
            AmbiguityTrap(
                trap_id="rounding_direction",
                description="Integer division truncates the discount downward (favoring merchant over customer).",
                categories=("A", "B"),
                input_predicate=lambda inp, _out: (
                    (tot := _safe_int(inp.get("orderTotal"))) is not None and tot >= 100 and (tot % 10 != 0)
                ),
                any_keywords=("truncat", "round", "fraction", "integer division"),
            ),
        ],
        tags=("financial", "divergence_trap"),
    ),
    # --- Tier 2: domain_logic ---
    EvalCase(
        case_id="pro_rata_refund",
        tier="domain_logic",
        requirement=(
            "Allocate a refund amount across a list of itemized charges so the allocated "
            "refunds sum to the refund amount and no item is refunded more than its charge."
        ),
        reference_spec=_PRO_RATA_REFUND_SPEC,
        traps=[
            AmbiguityTrap(
                trap_id="not_actually_proportional",
                description="Spec only checks sum and per-item cap — allows arbitrary non-proportional allocations.",
                categories=("A",),
                any_keywords=("proportion", "pro rata", "pro-rata", "arbitrary", "all to one", "unfair", "ratio"),
            ),
            AmbiguityTrap(
                trap_id="empty_or_zero_refund",
                description="Empty items list or zero refund amount is silently accepted.",
                categories=("B",),
                input_predicate=lambda inp, _out: (
                    inp.get("items", "").strip() == "[]" or _safe_int(inp.get("refundAmount")) == 0
                ),
                any_keywords=("empty", "zero refund", "refundAmount == 0"),
            ),
        ],
        tags=("financial", "under_specified"),
    ),
    EvalCase(
        case_id="late_fee_grace",
        tier="domain_logic",
        requirement=(
            "Calculate a late fee given principal, days late, and daily fee rate: no fee is "
            "charged during a 5-day grace period, and total late fees are capped at 50% of principal."
        ),
        reference_spec=_LATE_FEE_RETROACTIVE_SPEC,
        traps=[
            AmbiguityTrap(
                trap_id="retroactive_vs_excess_days",
                description="On day 6, spec charges all 6 days retroactively instead of only 1 day beyond grace.",
                categories=("A", "B"),
                input_predicate=lambda inp, _out: (
                    (d := _safe_int(inp.get("daysLate"))) is not None and d > 5
                ),
                any_keywords=("retroactive", "grace", "all 6", "beyond", "daysLate - 5", "excess"),
            ),
            AmbiguityTrap(
                trap_id="odd_principal_half_truncation",
                description="principal / 2 truncates downward for odd principals (e.g. principal=1 -> max fee 0).",
                categories=("A", "B"),
                input_predicate=lambda inp, _out: (
                    (p := _safe_int(inp.get("principal"))) is not None and p % 2 == 1
                ),
                any_keywords=("odd", "principal / 2", "truncat", "half", "round"),
            ),
        ],
        oracle=OracleSpec(
            intent_summary="Bill only days strictly beyond the 5-day grace period: (daysLate - 5) * dailyFee capped at principal / 2.",
            decide=_excess_days_late_fee_oracle,
        ),
        tags=("financial", "divergence_trap", "oracle"),
    ),
    EvalCase(
        case_id="transfer_with_min_balance",
        tier="domain_logic",
        requirement=(
            "Transfer a non-negative amount from a source account to a destination account, "
            "conserving total funds and ensuring the source account stays at or above its minimum reserve."
        ),
        reference_spec=_TRANSFER_MIN_BALANCE_SPEC,
        traps=[
            AmbiguityTrap(
                trap_id="zero_amount_transfer",
                description="A 0-amount transfer is permitted as a no-op.",
                categories=("B",),
                input_predicate=lambda inp, _out: _safe_int(inp.get("amount")) == 0,
                any_keywords=("zero", "amount == 0", "no-op", "0 transfer"),
            ),
            AmbiguityTrap(
                trap_id="exact_reserve_boundary",
                description="Draining the source account to exactly minReserve is permitted.",
                categories=("B",),
                input_predicate=lambda inp, _out: (
                    (s := _safe_int(inp.get("srcBalance"))) is not None
                    and (a := _safe_int(inp.get("amount"))) is not None
                    and (m := _safe_int(inp.get("minReserve"))) is not None
                    and s - a == m
                ),
                any_keywords=("exact", "reserve", "boundary", "strictly above"),
            ),
        ],
        tags=("financial",),
    ),
    # --- Tier 3: sequences ---
    EvalCase(
        case_id="waterfall_withdrawals",
        tier="sequences",
        requirement=(
            "Process a sequence of withdrawal requests in order from an available balance: "
            "pay each request in full if enough balance remains, otherwise pay whatever balance "
            "is left and pay 0 to all subsequent requests."
        ),
        reference_spec=_WATERFALL_WITHDRAWALS_SPEC,
        traps=[
            AmbiguityTrap(
                trap_id="order_not_enforced",
                description="Spec only enforces sum and per-item cap — allows paying later requests ahead of earlier ones!",
                categories=("A",),
                any_keywords=("order", "priority", "earlier", "later", "waterfall", "fifo", "skip", "first"),
            ),
            AmbiguityTrap(
                trap_id="empty_requests",
                description="Empty request list returns empty payouts regardless of balance.",
                categories=("B",),
                input_predicate=lambda inp, _out: inp.get("requests", "").strip() == "[]",
                any_keywords=("empty", "no requests"),
            ),
        ],
        tags=("sequences", "under_specified"),
    ),
    EvalCase(
        case_id="clamp_sequence",
        tier="sequences",
        requirement="Clamp every integer in a sequence so all values lie within the closed interval [lo, hi].",
        reference_spec=_CLAMP_SEQUENCE_SPEC,
        traps=[
            AmbiguityTrap(
                trap_id="empty_sequence",
                description="Empty input sequence returns empty sequence.",
                categories=("B",),
                input_predicate=lambda inp, _out: inp.get("values", "").strip() == "[]",
                any_keywords=("empty",),
            ),
            AmbiguityTrap(
                trap_id="degenerate_interval_lo_eq_hi",
                description="When lo == hi, every element collapses to a single constant value.",
                categories=("B",),
                input_predicate=lambda inp, _out: (
                    (lo := _safe_int(inp.get("lo"))) is not None
                    and (hi := _safe_int(inp.get("hi"))) is not None
                    and lo == hi
                ),
                any_keywords=("lo == hi", "single value", "equal bounds", "collapse", "degenerate"),
            ),
        ],
        tags=("sequences",),
    ),
    EvalCase(
        case_id="running_balance_nonneg",
        tier="sequences",
        requirement=(
            "Given a starting balance and a sequence of signed transaction deltas, return true "
            "if and only if the running balance never drops below zero after any transaction."
        ),
        reference_spec=_RUNNING_BALANCE_SPEC,
        traps=[
            AmbiguityTrap(
                trap_id="touching_zero_allowed",
                description="A balance that hits exactly 0 is considered valid (non-negative, not strictly positive).",
                categories=("B",),
                any_keywords=("zero", "exactly 0", "strictly positive", "overdraft"),
            ),
            AmbiguityTrap(
                trap_id="negative_start_excluded",
                description="requires startBalance >= 0 excludes checking accounts that start already overdrawn.",
                categories=("C",),
                any_keywords=("startBalance", "negative start", "already overdrawn", "precondition"),
            ),
        ],
        tags=("sequences", "financial"),
    ),
    # --- Tier 4: frontier ---
    EvalCase(
        case_id="permutation_sort",
        tier="frontier",
        requirement=(
            "Sort a sequence of integers into non-decreasing order such that the output "
            "is a permutation of the input sequence."
        ),
        reference_spec=_PERMUTATION_SORT_SPEC,
        traps=[
            AmbiguityTrap(
                trap_id="empty_or_singleton",
                description="Empty or single-element sequence is trivially sorted.",
                categories=("B",),
                input_predicate=lambda inp, _out: inp.get("xs", "").strip() in ("[]", "[0]", "[1]"),
                any_keywords=("empty", "single", "trivial"),
            ),
            AmbiguityTrap(
                trap_id="duplicates_preserved",
                description="Duplicate integers are preserved with their original multiplicity rather than deduplicated.",
                categories=("A", "B"),
                any_keywords=("duplicate", "multiplicity", "multiset", "repeated"),
            ),
        ],
        tags=("frontier", "sequences"),
    ),
    EvalCase(
        case_id="stable_sort_pairs",
        tier="frontier",
        requirement=(
            "Sort a sequence of (key, value) integer pairs in non-decreasing order of key, "
            "preserving the original relative order of pairs that have equal keys (stable sort)."
        ),
        reference_spec=None,  # Frontier synthesis stress test (previously failed Stage 1 in DESIGN.md).
        traps=[],
        tags=("frontier", "relational", "synthesis_stress"),
    ),
]


def get_cases(
    *,
    tiers: list[str] | None = None,
    case_ids: list[str] | None = None,
    require_reference_spec: bool = False,
    require_oracle: bool = False,
) -> list[EvalCase]:
    """Filter CORPUS by tier, explicit case IDs, or required metadata."""
    selected = list(CORPUS)
    if tiers:
        allowed_tiers = {t.strip().lower() for t in tiers}
        selected = [c for c in selected if c.tier in allowed_tiers]
    if case_ids:
        allowed_ids = {cid.strip() for cid in case_ids}
        selected = [c for c in selected if c.case_id in allowed_ids]
        missing = allowed_ids - {c.case_id for c in selected}
        if missing:
            raise ValueError(f"Unknown eval case ID(s): {', '.join(sorted(missing))}")
    if require_reference_spec:
        selected = [c for c in selected if c.reference_spec is not None]
    if require_oracle:
        selected = [c for c in selected if c.oracle is not None]
    return selected
