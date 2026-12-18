// Minimal safe-pattern training fixture; not a security guarantee.
pragma solidity ^0.8.20;

contract SafePatternExample {
    address public immutable owner;
    mapping(address => uint256) private balances;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function balanceOf(address account) external view returns (uint256) {
        return balances[account];
    }

    function ownerAddress() external view returns (address) {
        return owner;
    }
}
