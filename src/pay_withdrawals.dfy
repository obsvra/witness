function remainingBalance(requests: seq<nat>, balance: nat, i: int): nat
  requires 0 <= i <= |requests|
  decreases i
{
  if i == 0 then balance
  else
    var prevRemaining := remainingBalance(requests, balance, i-1);
    if prevRemaining >= requests[i-1] then prevRemaining - requests[i-1] else 0
}
method payWithdrawals(requests: seq<nat>, balance: nat) returns (result: seq<nat>)
  ensures |result| == |requests|
  ensures forall i :: 0 <= i < |requests| ==> result[i] <= requests[i]
  ensures forall i :: 0 <= i < |requests| ==> result[i] == (if remainingBalance(requests, balance, i) >= requests[i] then requests[i] else remainingBalance(requests, balance, i))
{
result := [];
var cur := balance;
var idx := 0;
while idx < |requests|
  invariant 0 <= idx <= |requests|
  invariant |result| == idx
  invariant cur == remainingBalance(requests, balance, idx)
  invariant forall i :: 0 <= i < idx ==> result[i] <= requests[i]
  invariant forall i :: 0 <= i < idx ==> result[i] == (if remainingBalance(requests, balance, i) >= requests[i] then requests[i] else remainingBalance(requests, balance, i))
{
  var pay := if cur >= requests[idx] then requests[idx] else cur;
  result := result + [pay];
  cur := if cur >= requests[idx] then cur - requests[idx] else 0;
  idx := idx + 1;
}
}