pragma solidity ^0.8.20;
contract Vault is ReentrancyGuard {
  mapping(address => uint) public balances;
  function withdraw(uint a) public nonReentrant {
    require(balances[msg.sender] >= a);
    balances[msg.sender] -= a;
    (bool ok, ) = msg.sender.call{value: a}("");
    require(ok);
  }
}
