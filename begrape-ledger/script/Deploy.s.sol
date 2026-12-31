// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Script, console} from "forge-std/Script.sol";
import {BeGrapeLedger} from "../src/BeGrapeLedger.sol";

/// Deploy del registro. La chiave si passa da riga di comando, mai in un file:
///   forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast --private-key "$BEGRAPE_ADMIN_KEY"
/// Su un Anvil appena avviato, con l'account 0, l'indirizzo è 0x5FbDB2315678afecb367f032d93F642f64180aa3.
contract Deploy is Script {
    function run() external returns (BeGrapeLedger ledger) {
        require(block.chainid == 31337, "BeGrape opera solo su Anvil locale (chainId 31337). Azione: avvia Anvil locale o verifica l'opzione --rpc-url.");
        vm.startBroadcast();
        ledger = new BeGrapeLedger();
        vm.stopBroadcast();
        console.log("BeGrapeLedger:", address(ledger));
    }
}
