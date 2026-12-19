// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract VulnerableTxOrigin {
    address public owner; //@ proprietaire de contrat 
    mapping(address => uint256) public balances; //assosier kol @ bl montatnt mte3ha

    //ye5dem marra khw au moment du deploiement du cont 
    constructor() {
        owner = msg.sender; //@pers qui deploie el contrat 
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdrawAll() external {
        require(tx.origin == owner, "Not owner"); //verifie @ qui a lance la transcation initiale 
        uint256 balance = address(this).balance; //stocker montant mte3 el contrat
        (bool ok, ) = owner.call{value: balance}(""); //el appel eli bech va envoie argent
        require(ok, "Transfer failed");
    }
}