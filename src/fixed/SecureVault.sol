// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
 //bech tjib el anti-reentrancy guard mte3 openzeppelin
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

//heritage ml reentrancyGuard mte3 openzeppelin
contract SecureVault is ReentrancyGuard {
    //mapping mte3 les utilisateurs kol wehed w ch3andou balance 
    mapping(address => uint256) public balances;

    //external ay3ni tnajem t3ayetlha men barra mte3 le contrat
    function deposit() external payable {
        balances[msg.sender] += msg.value; //msd.sender howa eli 3ayet lel fct w msg.value howa l'ETH eli b3athou
    }

    //nonReentrant yverifie eli mefama hata had 9A3ed yejbed 9bal meyejbedlek w ken t3aytelha kather mn marra t3ayetlek ll revert
    function withdraw() external nonReentrant {
        // ychouf 9Adeh andek se3a
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to withdraw");

        // nho tel balance 0 9bal menab3ethlek bech ken el hacker haab yejbed marra o5ra y9olo dowiiiw  
        balances[msg.sender] = 0;

        // tw tab3athlek l'ETH mte3ek
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send failed"); // ken el bi3a memchetch ta3mel cancel l kol chay w yarja3 registre kif meken
    }
}
