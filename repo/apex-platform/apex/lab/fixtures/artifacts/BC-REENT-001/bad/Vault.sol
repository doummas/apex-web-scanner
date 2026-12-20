pragma solidity ^0.6.0;
contract Vault {
  mapping(address => uint) public balances;
  address owner;
  function withdraw(uint a) public {
    require(balances[msg.sender] >= a);
    (bool ok, ) = msg.sender.call{value: a}("");
    balances[msg.sender] -= a;
  }
  function setOwner(address o) public { require(tx.origin == owner); owner = o; }
  function ping(address t) public {
    t.call("");
  }
}
