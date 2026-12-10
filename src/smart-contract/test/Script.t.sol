// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";
import {BeGrapeLedger} from "../BeGrapeLedger.sol";
import {Deploy} from "../script/Deploy.s.sol";
import {ConcediRuoli} from "../script/ConcediRuoli.s.sol";

/// Script di deploy e di concessione dei ruoli (§5.5), eseguiti come farebbe forge script.
contract ScriptTest is Test {
    function test_rf_13_04_deploy_e_ruoli() public {
        BeGrapeLedger ledger = new Deploy().run();
        // con broadcast senza chiave il mittente è quello predefinito di forge: diventa amministratore (rf-13_04)
        assertTrue(ledger.hasRole(ledger.DEFAULT_ADMIN_ROLE(), DEFAULT_SENDER));

        address registrante = makeAddr("registrante");
        address segnalatore = makeAddr("segnalatore");
        vm.setEnv("BEGRAPE_INDIRIZZO_REGISTRO", vm.toString(address(ledger)));
        vm.setEnv("BEGRAPE_REGISTRANTE", vm.toString(registrante));
        vm.setEnv("BEGRAPE_SEGNALATORE", vm.toString(segnalatore));
        new ConcediRuoli().run();
        assertTrue(ledger.hasRole(ledger.REGISTRANT_ROLE(), registrante));
        assertTrue(ledger.hasRole(ledger.REPORTER_ROLE(), segnalatore));
        assertFalse(ledger.hasRole(ledger.REPORTER_ROLE(), registrante));
    }

    function test_rnf_25_script_rifiutano_reti_non_locali() public {
        vm.chainId(1);
        Deploy d = new Deploy();
        vm.expectRevert(bytes("BeGrape opera solo su Anvil locale (chainId 31337)"));
        d.run();
        ConcediRuoli c = new ConcediRuoli();
        vm.expectRevert(bytes("BeGrape opera solo su Anvil locale (chainId 31337)"));
        c.run();
    }
}
