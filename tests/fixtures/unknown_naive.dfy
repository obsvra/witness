function SumSeq(s: seq<nat>): nat
{
  if |s| == 0 then 0 else s[0] + SumSeq(s[1..])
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
  {
    shares := shares + (if i < remainder then [base + 1] else [base]);
    i := i + 1;
  }
}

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
