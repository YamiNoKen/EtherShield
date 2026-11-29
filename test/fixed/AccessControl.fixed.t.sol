// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

// importation ll tool kit mte3 forge ll testing
import {Test} from "forge-std/Test.sol";
// jebna el interface mte3 l'AccessControl mte3 openzeppelin bech n7awel njarbouh
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
// jebna el contrat eli bech njarbouh
import {SecureAccess} from "../../src/fixed/SecureAccess.sol";


contract AccessControlFixedTest is Test {
    SecureAccess target; //var chenhoto feha @ el contrat eli bech njarbouh
    address admin = makeAddr("admin"); //@ wahmeya ll amdin
    address treasury = makeAddr("treasury");  //@ wahmeya ll tresor eli chye9belel frais
    address attacker = makeAddr("attacker");  //@ wahmeya ll hacker
    address newTreasury = makeAddr("newTreasury"); //@jdida mte3 treso bech njarbo beha ken sar changement mte3 feeRecipient
    //te5dem auto 9bal el test
    function setUp() public {
        target = new SecureAccess(admin, treasury); //na3tiw el admin el badget w n9olo raw el frai chyemchi ll treasury
        vm.deal(address(this), 5 ether); //na3ti el contrat 5 eth bech ynajem y3ayet 
        target.pay{value: 5 ether}(); //Nba3thou el 5 ETH l'contrat SecureAccess bch ykoun fih flous
    }

    //fct eli chethather msg d'erreur
    function _unauthorized(address who) internal view returns (bytes memory) {
        //chet9ol raw hethi el erreur bech tben mte3 hacker ken 7awel y3ayet lel fct eli 7atha b role ADMIN_ROLE
        return abi.encodeWithSelector(
            IAccessControl.AccessControlUnauthorizedAccount.selector, who, target.ADMIN_ROLE()
        );
    }

    //verifier si hacker mezel ma ynajemch ybadal el feeRecipient
    function test_AttackerCannotChangeFeeRecipient() public {
        bytes memory err = _unauthorized(attacker); //nhather el msg d'erreur 
        vm.startPrank(attacker); //thot fi bell el blockchain raw ay 3ita tw raw attacker how aeli 3ayet
        vm.expectRevert(err); //bech yafichie el msg d'erreur 
        target.setFeeRecipient(attacker); //hacker chihawel ybadel el feeRecipient 
        vm.stopPrank(); 
        assertEq(target.feeRecipient(), treasury); //verifie ken el address mte3 feeRecipient mezel howa treasury wala le
    }

    //verifie eli hacker meynajemch ybadel el frais mte3 el contrat
    function test_AttackerCannotChangeFees() public {
        bytes memory err = _unauthorized(attacker);
        vm.prank(attacker);
        vm.expectRevert(err);
        target.setFeeBps(10_000);//hacker chihawel yhot 100% frais
    }

    //verifie eli hacke rmeynajemch yhot rouho b role ADMIN_ROLE
    function test_AttackerCannotGrantItselfTheRole() public {
        bytes32 adminRole = target.ADMIN_ROLE(); //chta9ra hash mte3 amdin_role
        bytes32 defaultAdmin = target.DEFAULT_ADMIN_ROLE();
        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, attacker, defaultAdmin
            )
        );
        target.grantRole(adminRole, attacker); //hacker chijareb ya3ti rouho role ADMIN_ROLE
    }

    //verifie eli hacker meynajemch y7ot rouho b role DEFAULT_ADMIN_ROLE weli admin ha9i9i howa eli ynajem
    function test_AdminCanStillManageParameters() public {
        vm.prank(admin);
        target.setFeeRecipient(newTreasury);
        assertEq(target.feeRecipient(), newTreasury); //verifie ken el adresse tbadlet w wala le

        target.collectFees(); //chi3ayet ll fct collectFees bech yajma3 w yb3ath el flous ll newTreasury
        assertEq(newTreasury.balance, 5 ether); //verifie ken el newTreasury 3andou 5 ETH wala le
    }

    //verifier eli hata admin meynajemch yziid el frais mte3 el contrat 3la 10% (1000 bps)
    function test_FeeCappedForAdmin() public {
        vm.prank(admin);
        vm.expectRevert(SecureAccess.FeeTooHigh.selector);
        target.setFeeBps(10_000);
    }
}
