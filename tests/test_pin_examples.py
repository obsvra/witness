"""Stdlib unittest suite for Roadmap #1: Pin confirmed examples into locked spec & testgen."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from witness.confirm import ConfirmationResult, Decision, confirm_findings
from witness.contract_bind import check_contract_binding
from witness.critique import Finding
from witness.dafny_runner import run_dafny
from witness.draft import DraftSpec
from witness.lock import (
    apply_pinned_examples,
    build_pinned_ensures_clause,
    draft_spec_from_locked,
    lock_spec,
    write_locked_spec,
)
from witness.session import (
    Respondent,
    SessionStore,
    create_session,
    finalize_critique_findings,
    record_decisions,
)
from witness.testgen import generate_boundary_tests, render_confirmed_example_tests


def _split_payment_spec() -> DraftSpec:
    return DraftSpec(
        method_name="SplitPayment",
        parameters=[
            {"name": "totalCents", "type": "nat"},
            {"name": "numRecipients", "type": "nat"},
        ],
        return_name="shares",
        return_type="seq<nat>",
        requires=["numRecipients > 0"],
        ensures=[
            "|shares| == numRecipients",
            "SumSeq(shares) == totalCents",
            "forall i, j :: 0 <= i < numRecipients && 0 <= j < numRecipients ==> shares[i] <= shares[j] + 1",
        ],
        helper_functions=[
            {
                "name": "SumSeq",
                "dafny_code": (
                    "function SumSeq(s: seq<nat>): nat {\n"
                    "  if |s| == 0 then 0 else s[0] + SumSeq(s[1..])\n"
                    "}"
                ),
            }
        ],
    )


class TestPinExamples(unittest.TestCase):
    def test_build_and_apply_pinned_ensures_dedup_and_skip_cat_c(self) -> None:
        spec = _split_payment_spec()
        f_concrete = Finding(
            category="A",
            inputs={"totalCents": "10", "numRecipients": "3"},
            output="[3, 3, 4]",
            spec_justification="relational",
            human_concern="extra cent placement",
            gate_passed=True,
        )
        f_cat_c = Finding(
            category="C",
            inputs={"totalCents": "0"},
            output=None,
            spec_justification="scope",
            human_concern="zero allowed",
            gate_passed=True,
        )
        clause = build_pinned_ensures_clause(spec, f_concrete)
        self.assertEqual(clause, "(totalCents == 10 && numRecipients == 3) ==> shares == [3, 3, 4]")
        self.assertIsNone(build_pinned_ensures_clause(spec, f_cat_c))

        updated, added = apply_pinned_examples(
            spec,
            [
                Decision(finding=f_concrete, accepted=True, pin=True),
                Decision(finding=f_concrete, accepted=True, pin=True),
                Decision(finding=f_cat_c, accepted=True, pin=True),
            ],
        )
        self.assertEqual(added, [clause])
        self.assertEqual(updated.ensures[-1], clause)
        self.assertEqual(len(updated.ensures), len(spec.ensures) + 1)

    def test_confirm_findings_pin_token_sets_pin_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            spec = _split_payment_spec()
            f1 = Finding(
                category="A",
                inputs={"totalCents": "10", "numRecipients": "3"},
                output="[3, 3, 4]",
                spec_justification="relational",
                human_concern="placement",
                gate_passed=True,
            )
            f2 = Finding(
                category="C",
                inputs={"totalCents": "0", "numRecipients": "1"},
                output=None,
                spec_justification="scope",
                human_concern="zero",
                gate_passed=True,
            )
            answers = iter(["p", "y"])
            res = confirm_findings(
                spec,
                [f1, f2],
                ask=lambda _prompt: next(answers),
                log_path=tmp_path / "log.jsonl",
            )
            self.assertTrue(res.all_accepted)
            self.assertTrue(res.decisions[0].accepted and res.decisions[0].pin)
            self.assertTrue(res.decisions[1].accepted and not res.decisions[1].pin)

    def test_session_record_threads_pin_into_locked_spec(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            store = SessionStore(tmp_path)
            sess = create_session(store, "Split payment evenly", auto_prove=False)
            spec = _split_payment_spec()
            sess.current_spec = spec
            sess.current_spec_hash = "abc"
            sess.current_round = 1
            store.save_session(sess)

            f = Finding(
                category="A",
                inputs={"totalCents": "10", "numRecipients": "3"},
                output="[3, 3, 4]",
                spec_justification="relational",
                human_concern="placement",
                gate_passed=True,
                output_unique=False,
            )
            sess = finalize_critique_findings(store, sess, spec, [f])
            fid = sess.pending_findings[0]["finding_id"]

            updated = record_decisions(
                store,
                sess.id,
                [{"finding_id": fid, "verdict": "accept", "pin": True}],
                respondent=Respondent(id="owner", role="owner"),
                surface="ui",
                log_path=tmp_path / "log.jsonl",
            )
            self.assertIsNotNone(updated.lock_path)
            assert updated.lock_path is not None
            locked_data = json.loads((tmp_path / updated.lock_path).read_text())
            self.assertTrue(locked_data["confirmations"][0]["pinned"])
            self.assertIn("shares == [3, 3, 4]", locked_data["confirmations"][0]["pinned_clause"])
            self.assertIn("shares == [3, 3, 4]", locked_data["spec_text"])
            assert updated.current_spec is not None
            self.assertTrue(any("shares == [3, 3, 4]" in e for e in updated.current_spec.ensures))

    def test_live_dafny_pinned_spec_rejects_wrong_tiebreak_and_testgen_emits_test(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            spec = _split_payment_spec()
            f = Finding(
                category="A",
                inputs={"totalCents": "10", "numRecipients": "3"},
                output="[3, 3, 4]",
                spec_justification="relational",
                human_concern="placement",
                gate_passed=True,
            )
            locked = lock_spec(
                spec,
                "Split payment with extra cents at the end",
                ConfirmationResult(all_accepted=True, decisions=[Decision(finding=f, accepted=True, pin=True)]),
            )
            lock_path = write_locked_spec(locked, specs_dir=tmp_path / "specs")
            pinned_spec = draft_spec_from_locked(locked)
            self.assertIsNotNone(pinned_spec)
            assert pinned_spec is not None

            front_impl = (
                pinned_spec.to_dafny().replace(
                    "// implementation goes here -- stage [6], not this stage",
                    """
  var base := totalCents / numRecipients;
  var rem := totalCents % numRecipients;
  shares := [];
  var i := 0;
  while i < numRecipients
    invariant 0 <= i <= numRecipients
    invariant |shares| == i
    invariant SumSeq(shares) == i * base + (if i < rem then i else rem)
    invariant forall x :: 0 <= x < i ==> shares[x] == (if x < rem then base + 1 else base)
  {
    var next := if i < rem then base + 1 else base;
    SumSeqAppend(shares, next);
    shares := shares + [next];
    i := i + 1;
  }
""",
                )
                + """
lemma SumSeqAppend(s: seq<nat>, x: nat)
  ensures SumSeq(s + [x]) == SumSeq(s) + x
{
  if |s| == 0 {} else {
    assert (s + [x])[1..] == s[1..] + [x];
    SumSeqAppend(s[1..], x);
  }
}
"""
            )
            self.assertTrue(check_contract_binding(front_impl, locked).matched)
            front_dfy = tmp_path / "front.dfy"
            front_dfy.write_text(front_impl)
            self.assertNotEqual(run_dafny("verify", [str(front_dfy)]).returncode, 0)

            back_impl = (
                pinned_spec.to_dafny().replace(
                    "// implementation goes here -- stage [6], not this stage",
                    """
  var base := totalCents / numRecipients;
  var rem := totalCents % numRecipients;
  var front := numRecipients - rem;
  shares := [];
  var i := 0;
  while i < numRecipients
    invariant 0 <= i <= numRecipients
    invariant |shares| == i
    invariant SumSeq(shares) == i * base + (if i > front then i - front else 0)
    invariant forall x :: 0 <= x < i ==> shares[x] == (if x >= front then base + 1 else base)
  {
    var next := if i >= front then base + 1 else base;
    SumSeqAppend(shares, next);
    shares := shares + [next];
    i := i + 1;
  }
""",
                )
                + """
lemma SumSeqAppend(s: seq<nat>, x: nat)
  ensures SumSeq(s + [x]) == SumSeq(s) + x
{
  if |s| == 0 {} else {
    assert (s + [x])[1..] == s[1..] + [x];
    SumSeqAppend(s[1..], x);
  }
}
"""
            )
            back_dfy = tmp_path / "src" / "split_payment.dfy"
            back_dfy.parent.mkdir(parents=True, exist_ok=True)
            back_dfy.write_text(back_impl)
            self.assertEqual(run_dafny("verify", [str(back_dfy)]).returncode, 0)

            block, count = render_confirmed_example_tests(locked, "SplitPaymentModule", pinned_only=True)
            self.assertEqual(count, 1)
            self.assertIn("WitnessPinnedExample_1", block)
            self.assertIn("expect actual == [3, 3, 4];", block)

            tg = generate_boundary_tests(back_dfy, spec_path=lock_path, out_path=tmp_path / "split_tests.dfy")
            self.assertTrue(tg.success, msg=tg.error)
            self.assertIn("WitnessPinnedExample_1", tg.test_source)
            self.assertGreaterEqual(tg.test_count, 1)


if __name__ == "__main__":
    unittest.main()
