module PostTransactionModule {
  method {:testEntry} PostTransaction(balanceCents: int, transactionCents: int) returns (accepted: bool, newBalance: int)
    ensures transactionCents >= 0 ==> accepted && newBalance == balanceCents + transactionCents
    ensures transactionCents < 0 && balanceCents + transactionCents < -2500 ==> !accepted && newBalance == balanceCents
    ensures transactionCents < 0 && balanceCents + transactionCents >= -2500 && balanceCents + transactionCents < -1000 ==> accepted && newBalance == balanceCents + transactionCents - 1000
    ensures transactionCents < 0 && balanceCents + transactionCents >= -1000 ==> accepted && newBalance == balanceCents + transactionCents
  {
    if transactionCents >= 0 {
      accepted := true;
      newBalance := balanceCents + transactionCents;
    } else {
      var candidate := balanceCents + transactionCents;
      if candidate < -2500 {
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
}

module PostTransactionModuleUnitTests {
  import PostTransactionModule

  method {:test} Test0() {
    var accepted, newBalance := PostTransactionModule.PostTransaction(1, -963);
    expect accepted && newBalance == -962;
  }

  method {:test} Test1() {
    var accepted, newBalance := PostTransactionModule.PostTransaction(1, -1002);
    expect accepted && newBalance == -2001;
  }

  method {:test} Test2() {
    var accepted, newBalance := PostTransactionModule.PostTransaction(1, -2502);
    expect !accepted && newBalance == 1;
  }

  method {:test} Test3() {
    var accepted, newBalance := PostTransactionModule.PostTransaction(-500, 2000);
    expect accepted && newBalance == 1500;
  }

  method {:test} Test4() {
    var accepted, newBalance := PostTransactionModule.PostTransaction(-3000, 500);
    expect accepted && newBalance == -2500;
  }
}
