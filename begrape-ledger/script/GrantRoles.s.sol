// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script} from "forge-std/Script.sol";
import {BeGrapeLedger} from "../src/BeGrapeLedger.sol";

/// Concede REGISTRANT_ROLE e REPORTER_ROLE. Indirizzi da variabili d'ambiente, chiave da riga di comando:
///   BEGRAPE_REGISTRY_ADDRESS=0x... BEGRAPE_REGISTRANT=0x... BEGRAPE_REPORTER=0x... \
///   forge script script/GrantRoles.s.sol --rpc-url http://127.0.0.1:8545 --broadcast --private-key "$BEGRAPE_ADMIN_KEY"
contract GrantRoles is Script {
    function run() external {
        require(block.chainid == 31337, "BeGrape opera solo su Anvil locale (chainId 31337). Azione: avvia Anvil locale o verifica l'opzione --rpc-url.");
        BeGrapeLedger ledger = BeGrapeLedger(vm.envAddress("BEGRAPE_REGISTRY_ADDRESS"));
        address registrant = vm.envAddress("BEGRAPE_REGISTRANT");
        address reporter = vm.envAddress("BEGRAPE_REPORTER");
        vm.startBroadcast();
        ledger.grantRole(ledger.REGISTRANT_ROLE(), registrant);
        ledger.grantRole(ledger.REPORTER_ROLE(), reporter);
        vm.stopBroadcast();
    }
}
