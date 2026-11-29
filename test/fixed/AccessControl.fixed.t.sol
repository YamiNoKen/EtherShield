// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";
import {SecureAccess} from "../../src/fixed/SecureAccess.sol";

/// @notice PREUVE : un compte sans rôle ne peut plus modifier les paramètres critiques.
///         Commande : forge test --match-contract AccessControlFixedTest -vvvv
contract AccessControlFixedTest is Test {
    SecureAccess target;
    address admin = makeAddr("admin");
    address treasury = makeAddr("treasury");
    address attacker = makeAddr("attacker");
    address newTreasury = makeAddr("newTreasury");

    function setUp() public {
        target = new SecureAccess(admin, treasury);
        vm.deal(address(this), 5 ether);
        target.pay{value: 5 ether}();
    }

    function _unauthorized(address who) internal view returns (bytes memory) {
        return abi.encodeWithSelector(
            IAccessControl.AccessControlUnauthorizedAccount.selector, who, target.ADMIN_ROLE()
        );
    }

    function test_AttackerCannotChangeFeeRecipient() public {
        bytes memory err = _unauthorized(attacker);
        vm.startPrank(attacker);
        vm.expectRevert(err);
        target.setFeeRecipient(attacker);
        vm.stopPrank();
        assertEq(target.feeRecipient(), treasury);
    }

    function test_AttackerCannotChangeFees() public {
        bytes memory err = _unauthorized(attacker);
        vm.prank(attacker);
        vm.expectRevert(err);
        target.setFeeBps(10_000);
    }

    function test_AttackerCannotGrantItselfTheRole() public {
        bytes32 adminRole = target.ADMIN_ROLE();
        bytes32 defaultAdmin = target.DEFAULT_ADMIN_ROLE();
        vm.prank(attacker);
        vm.expectRevert(
            abi.encodeWithSelector(
                IAccessControl.AccessControlUnauthorizedAccount.selector, attacker, defaultAdmin
            )
        );
        target.grantRole(adminRole, attacker);
    }

    function test_AdminCanStillManageParameters() public {
        vm.prank(admin);
        target.setFeeRecipient(newTreasury);
        assertEq(target.feeRecipient(), newTreasury);

        target.collectFees();
        assertEq(newTreasury.balance, 5 ether);
    }

    function test_FeeCappedForAdmin() public {
        vm.prank(admin);
        vm.expectRevert(SecureAccess.FeeTooHigh.selector);
        target.setFeeBps(10_000);
    }
}
