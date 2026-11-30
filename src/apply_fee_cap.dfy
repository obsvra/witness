method ApplyFeeCap(requestedFee: int, cap: int) returns (actualFee: int)
  requires requestedFee >= 0
  requires cap >= 0
  ensures actualFee <= cap
  ensures actualFee <= requestedFee
  ensures requestedFee <= cap ==> actualFee == requestedFee
  ensures requestedFee > cap ==> actualFee == cap
  ensures actualFee >= 0
{

  if requestedFee <= cap {
    actualFee := requestedFee;
  } else {
    actualFee := cap;
  }
}