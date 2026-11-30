module PostTransactionModule {
  method {:testEntry} PostTransaction(balanceCents: int, transactionCents: int) returns (result: (bool, int))
    requires balanceCents > 0
    ensures balanceCents + transactionCents < -2500 ==> result == (false, balanceCents)
    ensures balanceCents + transactionCents >= -2500 && balanceCents + transactionCents < -1000 ==> result == (true, balanceCents + transactionCents - 1000)
    ensures balanceCents + transactionCents >= -1000 ==> result == (true, balanceCents + transactionCents)
  {
  var newBalance := balanceCents + transactionCents; if newBalance < -2500 { result := (false, balanceCents); } else if newBalance < -1000 { result := (true, newBalance - 1000); } else { result := (true, newBalance); }
  }
}

module PostTransactionModuleUnitTests {
import PostTransactionModule
method {:test} Test0() {
expect 1 > 0, "If this check fails at runtime, the test does not meet the preconditions";
var r0 := PostTransactionModule.PostTransaction(1, -963);
expect 1 + -963 < -2500 ==> r0 == (false, 1);
expect 1 + -963 >= -2500 && 1 + -963 < -1000 ==> r0 == (true, 1 + -963 - 1000);
expect 1 + -963 >= -1000 ==> r0 == (true, 1 + -963);
}
method {:test} Test1() {
expect 1 > 0, "If this check fails at runtime, the test does not meet the preconditions";
var r0 := PostTransactionModule.PostTransaction(1, -1002);
expect 1 + -1002 < -2500 ==> r0 == (false, 1);
expect 1 + -1002 >= -2500 && 1 + -1002 < -1000 ==> r0 == (true, 1 + -1002 - 1000);
expect 1 + -1002 >= -1000 ==> r0 == (true, 1 + -1002);
}
method {:test} Test2() {
expect 1 > 0, "If this check fails at runtime, the test does not meet the preconditions";
var r0 := PostTransactionModule.PostTransaction(1, -2502);
expect 1 + -2502 < -2500 ==> r0 == (false, 1);
expect 1 + -2502 >= -2500 && 1 + -2502 < -1000 ==> r0 == (true, 1 + -2502 - 1000);
expect 1 + -2502 >= -1000 ==> r0 == (true, 1 + -2502);
}

}
