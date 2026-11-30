method PostTransaction(balanceCents: int, transactionCents: int) returns (result: (bool, int))
  requires balanceCents > 0
  ensures balanceCents + transactionCents < -2500 ==> result == (false, balanceCents)
  ensures balanceCents + transactionCents >= -2500 && balanceCents + transactionCents < -1000 ==> result == (true, balanceCents + transactionCents - 1000)
  ensures balanceCents + transactionCents >= -1000 ==> result == (true, balanceCents + transactionCents)
{
var newBalance := balanceCents + transactionCents; if newBalance < -2500 { result := (false, balanceCents); } else if newBalance < -1000 { result := (true, newBalance - 1000); } else { result := (true, newBalance); }
}