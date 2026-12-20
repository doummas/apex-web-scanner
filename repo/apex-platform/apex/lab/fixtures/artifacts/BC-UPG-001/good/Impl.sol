contract Impl is Initializable, UUPSUpgradeable, OwnableUpgradeable {
  uint256[50] private __gap;
  address owner;
  constructor() { _disableInitializers(); }
  function initialize(address o) public initializer { owner = o; }
  function _authorizeUpgrade(address n) internal override onlyOwner {}
}
