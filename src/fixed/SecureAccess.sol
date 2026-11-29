// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

/// @title SecureAccess
/// @notice Version corrigée de VulnerableAccess : les fonctions critiques exigent le rôle ADMIN_ROLE.
/// @dev Analogie : la salle des coffres a maintenant une serrure, et seuls les détenteurs
///      d'un badge "ADMIN" peuvent l'ouvrir. AccessControl (OpenZeppelin) gère les badges.
contract SecureAccess is AccessControl {
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");

    address public feeRecipient;
    uint256 public feeBps;

    error ZeroAddress();
    error FeeTooHigh();

    constructor(address admin, address _feeRecipient) {
        if (admin == address(0) || _feeRecipient == address(0)) revert ZeroAddress();
        // DEFAULT_ADMIN_ROLE peut attribuer/retirer les rôles ; ADMIN_ROLE peut changer les paramètres.
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
        _grantRole(ADMIN_ROLE, admin);
        feeRecipient = _feeRecipient;
        feeBps = 100;
    }

    function pay() external payable {}

    /// @dev Le modificateur onlyRole fait revert si msg.sender n'a pas le rôle.
    function setFeeRecipient(address newRecipient) external onlyRole(ADMIN_ROLE) {
        if (newRecipient == address(0)) revert ZeroAddress();
        feeRecipient = newRecipient;
    }

    function setFeeBps(uint256 newFeeBps) external onlyRole(ADMIN_ROLE) {
        if (newFeeBps > 1_000) revert FeeTooHigh(); // plafond de 10 %
        feeBps = newFeeBps;
    }

    /// @notice Les frais ne vont qu'à feeRecipient, qui ne peut plus être changé par n'importe qui.
    function collectFees() external {
        (bool ok, ) = feeRecipient.call{value: address(this).balance}("");
        require(ok, "transfer failed");
    }
}
