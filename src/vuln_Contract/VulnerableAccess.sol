// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract VulnerableAccess {
    address public owner;        // supposed admin of the contract
    address public feeRecipient; // address that receives collected fees
    uint256 public feeBps;       // fee rate in basis points (100 = 1%)

    constructor(address _feeRecipient) {
        owner = msg.sender;       // deployer becomes owner (but it's never checked below!)
        feeRecipient = _feeRecipient;
        feeBps = 100;
    }

    // BUG: anyone can call this and change where fees go
    function setFeeRecipient(address newRecipient) external {
        feeRecipient = newRecipient;
    }

    // BUG: anyone can call this and change the fee rate
    function setFeeBps(uint256 newFeeBps) external {
        feeBps = newFeeBps;
    }

    // BUG: anyone can call this and make themselves "owner"
    function setOwner(address newOwner) external {
        owner = newOwner;
    }

    // Sends the whole contract balance to feeRecipient
    // Not buggy by itself, but dangerous because feeRecipient can be hijacked above
    function collectFees() external {
        (bool ok, ) = feeRecipient.call{value: address(this).balance}("");
        require(ok, "transfer failed");
    }
}