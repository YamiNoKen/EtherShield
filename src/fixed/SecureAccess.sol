// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;
//importation de la librairie OpenZeppelin AccessControl ll les rôles d'accès
// ken eli andhom badge admin ynajmo ybaddlou les paramètres de frais

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

//il herite ml accessControl
contract SecureAccess is AccessControl {
    //identifiant mte3 role el amdin hash
    bytes32 public constant ADMIN_ROLE = keccak256("ADMIN_ROLE");
    
    address public feeRecipient; // @ mte3 recipient mte3 les frais
    uint256 public feeBps; // frais en basis points (bps) : 100 bps = 1 %

    error ZeroAddress(); //erreur personnalise consome moins de gaz
    error FeeTooHigh(); //erreur ll les frais trop élevés

    //tsirlo run marra wahda fl deploiement mte3 le contrat
    constructor(address admin, address _feeRecipient) {
        //verifier ken el admin w le feeRecipient mte3homch zero address
        if (admin == address(0) || _feeRecipient == address(0)) revert ZeroAddress();
        
        _grantRole(DEFAULT_ADMIN_ROLE, admin); //EL ADMIN CHTA3TIH BADGE DEFAULT_ADMIN_ROLE peut accorder et révoquer des rôles.
        _grantRole(ADMIN_ROLE, admin); //EL ADMIN CHTA3TIH BADGE ADMIN_ROLE peut changer les paramètres.
        feeRecipient = _feeRecipient;
        feeBps = 100; //ya3ni 1% de frais par défaut
    }
    //fct vide ama payable pour recevoir les frais de la part du vault
    function pay() external payable {}

    //fct eli permet de changer le destinataire des frais 
    //modificateur onlyRole fait revert si msg.sender n'a pas le rôle.
    function setFeeRecipient(address newRecipient) external onlyRole(ADMIN_ROLE) {
        if (newRecipient == address(0)) revert ZeroAddress();
        feeRecipient = newRecipient;
    }
    //fct bech tbadel el frais 9Adeh 
    function setFeeBps(uint256 newFeeBps) external onlyRole(ADMIN_ROLE) {
        if (newFeeBps > 1_000) revert FeeTooHigh(); // plafond de 10 % hatta el amdin ynajemch yhot 100%
        feeBps = newFeeBps;
    }

    //public ay wehed ynajem y3aytelha ama me3ana 3leh chen5afo 5ater deja el feeRecipient mte3na 3andou el badge admin deja
    function collectFees() external {
        (bool ok, ) = feeRecipient.call{value: address(this).balance}(""); //bech tab3eth el flous kolhaa el i fl contrat ll feeRecipient
        require(ok, "transfer failed");
    }
}
