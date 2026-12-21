// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {BeGrapeLedger} from "../src/BeGrapeLedger.sol";

contract BeGrapeLedgerTest is Test {
    BeGrapeLedger ledger;
    address registrant = makeAddr("registrant");

    function setUp() public {
        ledger = new BeGrapeLedger();
        ledger.grantRole(ledger.REGISTRANT_ROLE(), registrant);
    }

    // --- helpers ---

    function _none() internal pure returns (bytes32[] memory) {
        return new bytes32[](0);
    }

    // --- registration ---

    function test_rf_06_06_sbomRefInEvent() public {
        bytes32 hx = sha256("x"); // sha256 is a precompile: compute it before vm.prank
        vm.recordLogs();
        vm.prank(registrant);
        ledger.register("pkg:maven/x/app@1.0.0", "", hx, "ipfs://bafyabc", _none());
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (, , bytes32 h, string memory ref) = abi.decode(logs[0].data, (string, string, bytes32, string));
        assertEq(h, sha256("x"));
        assertEq(ref, "ipfs://bafyabc");
    }
}