method PostTransaction(balanceCents: int, transactionCents: int) returns (accepted: bool, newBalance: int)
  ensures transactionCents >= 0 ==> accepted && newBalance == balanceCents + transactionCents
  ensures transactionCents < 0 && balanceCents + transactionCents < -1500 ==> !accepted && newBalance == balanceCents
  ensures transactionCents < 0 && balanceCents + transactionCents >= -1500 && balanceCents + transactionCents < -1000 ==> accepted && newBalance == balanceCents + transactionCents - 1000
  ensures transactionCents < 0 && balanceCents + transactionCents >= -1000 ==> accepted && newBalance == balanceCents + transactionCents
  ensures balanceCents >= -2500 ==> newBalance >= -2500
{
  if transactionCents >= 0 {
    accepted := true;
    newBalance := balanceCents + transactionCents;
  } else {
    var candidate := balanceCents + transactionCents;
    if candidate < -1500 {
      accepted := false;
      newBalance := balanceCents;
    } else if candidate < -1000 {
      accepted := true;
      newBalance := candidate - 1000;
    } else {
      accepted := true;
      newBalance := candidate;
    }
  }
}
