// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script} from "forge-std/Script.sol";
import {BeGrapeLedger} from "../BeGrapeLedger.sol";

/// Concede REGISTRANT_ROLE e REPORTER_ROLE. Indirizzi da variabili d'ambiente, chiave da riga di comando:
///   BEGRAPE_INDIRIZZO_REGISTRO=0x... BEGRAPE_REGISTRANTE=0x... BEGRAPE_SEGNALATORE=0x... \
///   forge script script/ConcediRuoli.s.sol --rpc-url http://127.0.0.1:8545 --broadcast --private-key "$BEGRAPE_CHIAVE_ADMIN"
contract ConcediRuoli is Script {
    function run() external {
        require(block.chainid == 31337, "BeGrape opera solo su Anvil locale (chainId 31337)");
        BeGrapeLedger ledger = BeGrapeLedger(vm.envAddress("BEGRAPE_INDIRIZZO_REGISTRO"));
        address registrante = vm.envAddress("BEGRAPE_REGISTRANTE");
        address segnalatore = vm.envAddress("BEGRAPE_SEGNALATORE");
        vm.startBroadcast();
        ledger.grantRole(ledger.REGISTRANT_ROLE(), registrante);
        ledger.grantRole(ledger.REPORTER_ROLE(), segnalatore);
        vm.stopBroadcast();
    }
}
