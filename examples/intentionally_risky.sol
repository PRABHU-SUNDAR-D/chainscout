// Intentionally risky training fixture. Never deploy.
pragma solidity ^0.8.20;
contract IntentionallyRisky {
    address public owner;
    function weakAuth() external view returns (bool) { return tx.origin == owner; }
    function timestampValue() external view returns (uint256) { return block.timestamp; }
    function delegate(address target, bytes calldata data) external {
        (bool ok,) = target.delegatecall(data);
        require(ok, "delegatecall failed");
    }
}
