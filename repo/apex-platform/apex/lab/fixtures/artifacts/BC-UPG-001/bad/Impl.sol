contract Impl is Initializable, UUPSUpgradeable {
  address owner;
  constructor() { owner = msg.sender; }
  function initialize(address o) public { owner = o; }
  function _authorizeUpgrade(address n) internal override {}
}
