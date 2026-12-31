// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {BeGrapeLedger} from "../src/BeGrapeLedger.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {GrantRoles} from "../script/GrantRoles.s.sol";

/// Script di deploy e di concessione dei ruoli (§5.5), eseguiti come farebbe forge script.
contract ScriptTest is Test {
    function test_rf_13_04_deployAndGrantRoles() public {
        BeGrapeLedger ledger = new Deploy().run();
        // con broadcast senza chiave il mittente è quello predefinito di forge: diventa amministratore (rf-13_04)
        assertTrue(ledger.hasRole(ledger.DEFAULT_ADMIN_ROLE(), DEFAULT_SENDER));

        address registrant = makeAddr("registrant");
        address reporter = makeAddr("reporter");
        vm.setEnv("BEGRAPE_REGISTRY_ADDRESS", vm.toString(address(ledger)));
        vm.setEnv("BEGRAPE_REGISTRANT", vm.toString(registrant));
        vm.setEnv("BEGRAPE_REPORTER", vm.toString(reporter));
        new GrantRoles().run();
        assertTrue(ledger.hasRole(ledger.REGISTRANT_ROLE(), registrant));
        assertTrue(ledger.hasRole(ledger.REPORTER_ROLE(), reporter));
        assertFalse(ledger.hasRole(ledger.REPORTER_ROLE(), registrant));
    }

    function test_rnf_25_scriptsRejectNonLocalNetworks() public {
        vm.chainId(1);
        Deploy deploy = new Deploy();
        vm.expectRevert(bytes("BeGrape opera solo su Anvil locale (chainId 31337). Azione: avvia Anvil locale o verifica l'opzione --rpc-url."));
        deploy.run();
        GrantRoles grantRoles = new GrantRoles();
        vm.expectRevert(bytes("BeGrape opera solo su Anvil locale (chainId 31337). Azione: avvia Anvil locale o verifica l'opzione --rpc-url."));
        grantRoles.run();
    }
}
