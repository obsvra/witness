datatype LedgerState = LedgerState(balanceCents: int, txCount: nat)

method InitLedger(openingCents: int) returns (state: LedgerState)
  requires openingCents >= 0
  ensures state == LedgerState(openingCents, 0)
{
  state := LedgerState(openingCents, 0);
}

method PostLedger(state: LedgerState, amountCents: int) returns (nextState: LedgerState, accepted: bool, balanceCents: int)
  requires amountCents != 0
  ensures amountCents > 0 ==> accepted && nextState == LedgerState(state.balanceCents + amountCents, state.txCount + 1) && balanceCents == state.balanceCents + amountCents
  ensures amountCents < 0 && state.balanceCents + amountCents < -1500 ==> !accepted && nextState == state && balanceCents == state.balanceCents
  ensures amountCents < 0 && state.balanceCents + amountCents >= -1500 && state.balanceCents + amountCents < -1000 ==> accepted && nextState == LedgerState(state.balanceCents + amountCents - 1000, state.txCount + 1) && balanceCents == state.balanceCents + amountCents - 1000
  ensures amountCents < 0 && state.balanceCents + amountCents >= -1000 ==> accepted && nextState == LedgerState(state.balanceCents + amountCents, state.txCount + 1) && balanceCents == state.balanceCents + amountCents
  ensures state.balanceCents >= -2500 ==> nextState.balanceCents >= -2500 && balanceCents >= -2500
{
  if amountCents > 0 {
    var updated := state.balanceCents + amountCents;
    nextState := LedgerState(updated, state.txCount + 1);
    accepted := true;
    balanceCents := updated;
  } else {
    var candidate := state.balanceCents + amountCents;
    if candidate < -1500 {
      nextState := state;
      accepted := false;
      balanceCents := state.balanceCents;
    } else if candidate < -1000 {
      var updated := candidate - 1000;
      nextState := LedgerState(updated, state.txCount + 1);
      accepted := true;
      balanceCents := updated;
    } else {
      nextState := LedgerState(candidate, state.txCount + 1);
      accepted := true;
      balanceCents := candidate;
    }
  }
}
