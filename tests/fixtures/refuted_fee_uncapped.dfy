method ApplyFeeCapped(feeCents: nat, maxFeeCents: nat) returns (actualFee: nat)
  ensures actualFee <= maxFeeCents
  ensures actualFee <= feeCents
  ensures feeCents <= maxFeeCents ==> actualFee == feeCents
{
  actualFee := feeCents;
}

method CheckApplyFeeCapped(feeCents: nat, maxFeeCents: nat) returns (violated: string)
{
  var actualFee := ApplyFeeCapped(feeCents, maxFeeCents);
  if actualFee > maxFeeCents {
    return "actualFee <= maxFeeCents";
  }
  if actualFee > feeCents {
    return "actualFee <= feeCents";
  }
  if feeCents <= maxFeeCents && actualFee != feeCents {
    return "feeCents <= maxFeeCents ==> actualFee == feeCents";
  }
  return "";
}
