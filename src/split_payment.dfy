function SumSeq(s: seq<nat>): nat
{
  if |s| == 0 then 0 else s[0] + SumSeq(s[1..])
}

lemma SumSeqAppend(s: seq<nat>, x: nat)
  ensures SumSeq(s + [x]) == SumSeq(s) + x
{
  if |s| == 0 {
  } else {
    assert (s + [x])[1..] == s[1..] + [x];
    SumSeqAppend(s[1..], x);
  }
}

method SplitPayment(totalCents: nat, numRecipients: nat) returns (shares: seq<nat>)
  requires numRecipients > 0
  ensures |shares| == numRecipients
  ensures SumSeq(shares) == totalCents
  ensures forall i, j :: 0 <= i < numRecipients && 0 <= j < numRecipients
            ==> shares[i] <= shares[j] + 1
{
  var base := totalCents / numRecipients;
  var remainder := totalCents % numRecipients;
  shares := [];
  var i := 0;
  while i < numRecipients
    invariant 0 <= i <= numRecipients
    invariant |shares| == i
    invariant SumSeq(shares) == i * base + (if i < remainder then i else remainder)
    invariant forall x :: 0 <= x < i ==> shares[x] == base || shares[x] == base + 1
  {
    var next := if i < remainder then base + 1 else base;
    SumSeqAppend(shares, next);
    shares := shares + [next];
    i := i + 1;
  }
}

// Harness-support code, not part of the confirmed spec itself: mechanically
// derived from SplitPayment's ensures clauses so the fuzz harness never has
// to hand-port spec predicates into Python (see HARNESS.md's sync-drift
// concern). Hand-written for now; stage [5] lowering would eventually
// generate this automatically. Returns "" if no violation is found,
// otherwise the name of the first violated clause.
method CheckSplitPayment(totalCents: nat, numRecipients: nat) returns (violated: string)
  requires numRecipients > 0
{
  var shares := SplitPayment(totalCents, numRecipients);
  if |shares| != numRecipients {
    return "|shares| == numRecipients";
  }
  if SumSeq(shares) != totalCents {
    return "SumSeq(shares) == totalCents";
  }
  var fair := forall i, j :: 0 <= i < numRecipients && 0 <= j < numRecipients ==> shares[i] <= shares[j] + 1;
  if !fair {
    return "shares[i] <= shares[j] + 1";
  }
  return "";
}
