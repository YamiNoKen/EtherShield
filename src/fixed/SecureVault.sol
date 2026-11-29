// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title SecureVault
/// @notice Version corrigée de VulnerableVault. Deux défenses combinées :
///         1) Checks-Effects-Interactions (CEI) : on met l'état à jour AVANT d'envoyer l'ETH.
///         2) nonReentrant (OpenZeppelin) : un verrou qui interdit de rentrer deux fois.
contract SecureVault is ReentrancyGuard {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external nonReentrant {
        // CHECKS
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");

        // EFFECTS : le solde passe à zéro AVANT l'appel externe.
        // Même sans le verrou, un rappel verrait un solde de 0.
        balances[msg.sender] = 0;

        // INTERACTIONS : en dernier seulement.
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed");
    }
}
