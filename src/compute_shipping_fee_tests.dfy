module ComputeShippingFeeModule {
  method {:testEntry} ComputeShippingFee(orderTotal: int) returns (fee: int)
    requires orderTotal >= 0
    ensures orderTotal >= 100 ==> fee == 0
    ensures orderTotal < 100 ==> fee == 10
  {
  if orderTotal >= 100 { fee := 0; } else { fee := 10; }
  }
}

module ComputeShippingFeeModuleUnitTests {
import ComputeShippingFeeModule
method {:test} Test0() {
expect 0 >= 0, "If this check fails at runtime, the test does not meet the preconditions";
var r0 := ComputeShippingFeeModule.ComputeShippingFee(0);
expect 0 >= 100 ==> r0 == 0;
expect 0 < 100 ==> r0 == 10;
}
method {:test} Test1() {
expect 100 >= 0, "If this check fails at runtime, the test does not meet the preconditions";
var r0 := ComputeShippingFeeModule.ComputeShippingFee(100);
expect 100 >= 100 ==> r0 == 0;
expect 100 < 100 ==> r0 == 10;
}

}
