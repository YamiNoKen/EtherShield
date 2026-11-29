// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {SecureVault} from "../../src/fixed/SecureVault.sol";
import {ReentrancyAttacker} from "../../src/attackers/ReentrancyAttacker.sol";

/// @notice PREUVE : la MÊME attaque échoue contre SecureVault.
///         Commande : forge test --match-contract ReentrancyFixedTest -vvvv
contract ReentrancyFixedTest is Test {
    SecureVault vault;
    ReentrancyAttacker attacker;
    address victim = makeAddr("victim");
    address hacker = makeAddr("hacker");

    function setUp() public {
        vault = new SecureVault();
        vm.deal(victim, 10 ether);
        vm.prank(victim);
        vault.deposit{value: 10 ether}();

        vm.deal(hacker, 1 ether);
        attacker = new ReentrancyAttacker(address(vault), 1 ether);
    }

    function test_ReentrancyBlocked() public {
        vm.prank(hacker);
        vm.expectRevert(); // le ré-entrée est refusée => l'envoi échoue => tout est annulé
        attacker.attack{value: 1 ether}();

        assertEq(address(vault).balance, 10 ether, "victim funds intact");
        assertEq(vault.balances(victim), 10 ether);
    }

    function test_HonestUserCanStillWithdraw() public {
        vm.prank(victim);
        vault.withdraw();
        assertEq(victim.balance, 10 ether);
        assertEq(vault.balances(victim), 0);
    }
}
