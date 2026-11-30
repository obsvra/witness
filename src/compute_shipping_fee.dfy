method ComputeShippingFee(orderTotal: int) returns (fee: int)
  requires orderTotal >= 0
  ensures orderTotal >= 100 ==> fee == 0
  ensures orderTotal < 100 ==> fee == 10
{
if orderTotal >= 100 { fee := 0; } else { fee := 10; }
}