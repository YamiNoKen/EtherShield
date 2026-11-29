// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
// importation ll tool kit mte3 forge ll testing
import {Test} from "forge-std/Test.sol";
// jebna el contrat eli chenjarbouh 
import {SecureVault} from "../../src/fixed/SecureVault.sol";
// jebna el contrat mte3 l'attaquant eli bech y7awel y3ayet lel fct withdraw mte3 SecureVault
import {ReentrancyAttacker} from "../../src/attackers/ReentrancyAttacker.sol";
//forge test --match-contract ReentrancyFixedTest -vvvv


contract ReentrancyFixedTest is Test {
    SecureVault vault; // @el contrat mte3 le coffre eli bech njarboh
    ReentrancyAttacker attacker; //@ el hacker 
    address victim = makeAddr("victim"); //@ fictive user eli 3andou 10 ETH w bech y7awel y3ayet lel fct withdraw
    address hacker = makeAddr("hacker"); //@ el hacker 

    //fct te5dem auto çbal kol test bech thather el scene
    function setUp() public {
        vault = new SecureVault(); //n7athro coffre jdida
        vm.deal(victim, 10 ether); //bech ta3ti l'victim 10 ETH fictif bech ynajem yejbed
        vm.prank(victim); // bech t9ol ll blockchain eli ay haja chetsir raw m3aytelha el victim
        vault.deposit{value: 10 ether}(); //el victim sab 10 ETH fl coffre

        vm.deal(hacker, 1 ether); //bech ta3ti l'hacker 1 ETH fictif bech ynajem yejbed
        attacker = new ReentrancyAttacker(address(vault), 1 ether);//bech ta3ti l'hacker el contrat mte3ou w 1 ETH fictif bech ynajem yejbed
    }

    function test_ReentrancyBlocked() public {
        //chet9oul ll blockchain raw tw el victim howa eli 9a3ed y3ayet
        vm.prank(hacker);
        vm.expectRevert(); // le ré-entrée est refusée => l'envoi échoue => tout est annulé
        attacker.attack{value: 1 ether}(); //el hacker bech yattaque le coffre w y7awel yejbed 1 ETH

        assertEq(address(vault).balance, 10 ether, "victim funds intact"); //verifier eli l'victim 3andou 10 ETH fl coffre metmasouch
        assertEq(vault.balances(victim), 10 ether); //verifier eli registre mte3 l'victim fl mapping mte3 balances ma tbadalch
    }
    //verifie eli victim mezel ynajem yejbed l'ETH mte3ou
    function test_HonestUserCanStillWithdraw() public {
        vm.prank(victim);
        vault.withdraw();
        assertEq(victim.balance, 10 ether); //verifier eli l'victim 3andou 10 ETH fl wallet
        assertEq(vault.balances(victim), 0); //verifier eli registre mte3 l'victim fl mapping mte3 balances wala 0
    }
}
