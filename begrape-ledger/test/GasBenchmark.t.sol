// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {BeGrapeLedger} from "../src/BeGrapeLedger.sol";

/// rnf-34 (C4): gas di registrazione, interrogazione e propagazione su grafi di 10, 50, 100, 200 componenti.
/// Forme: "catena" (ogni componente dipende dal precedente) e "dag" (seme fisso, in media 3 dipendenze verso
/// componenti precedenti, almeno una: così tutti dipendono dal componente 0, la foglia segnalata).
/// Misure con vm.lastFrameGas(): gas di esecuzione della chiamata al registro, senza la codifica ABI del test e senza
/// il costo intrinseco della transazione (21.000 + calldata). Ogni misura usa un registro appena distribuito.
/// Scrive docs/gas/misure.csv; la tabella docs/gas/misure.md la genera script/gas-table.sh.
contract GasBenchmark is Test {
    string constant CSV = "../docs/gas/misure.csv";
    address registrant = makeAddr("registrante");
    address reporter = makeAddr("segnalatore");
    BeGrapeLedger ledger;

    function _nuovo() internal {
        ledger = new BeGrapeLedger();
        ledger.grantRole(ledger.REGISTRANT_ROLE(), registrant);
        ledger.grantRole(ledger.REPORTER_ROLE(), reporter);
    }

    function _purl(uint256 i) internal pure returns (string memory) {
        return string.concat("pkg:maven/it.team34.bench/c", vm.toString(i), "@1.0.0?type=jar");
    }

    function _grafo(uint256 n, bool catena) internal pure returns (BeGrapeLedger.ComponentRegistration[] memory g) {
        g = new BeGrapeLedger.ComponentRegistration[](n);
        uint256 seme = 42;
        for (uint256 i = 0; i < n; i++) {
            bytes32[] memory deps;
            if (i == 0) {
                deps = new bytes32[](0);
            } else if (catena) {
                deps = new bytes32[](1);
                deps[0] = keccak256(bytes(_purl(i - 1)));
            } else {
                // da 1 a 5 dipendenze distinte (media 3) tra i componenti precedenti
                seme = uint256(keccak256(abi.encode(seme)));
                uint256 k = 1 + (seme % 5);
                if (k > i) k = i;
                deps = new bytes32[](k);
                uint256 usate = 0;
                while (usate < k) {
                    seme = uint256(keccak256(abi.encode(seme)));
                    bytes32 d = keccak256(bytes(_purl(seme % i)));
                    bool doppia = false;
                    for (uint256 j = 0; j < usate; j++) if (deps[j] == d) doppia = true;
                    if (!doppia) deps[usate++] = d;
                }
            }
            g[i] = BeGrapeLedger.ComponentRegistration(_purl(i), "Apache-2.0", bytes32(0), "", deps);
        }
    }

    function _registra(BeGrapeLedger.ComponentRegistration[] memory g, uint256 lotto) internal returns (uint256 gas, uint256 tx_) {
        for (uint256 inizio = 0; inizio < g.length; inizio += lotto) {
            uint256 fine = inizio + lotto > g.length ? g.length : inizio + lotto;
            BeGrapeLedger.ComponentRegistration[] memory parte = new BeGrapeLedger.ComponentRegistration[](fine - inizio);
            for (uint256 i = inizio; i < fine; i++) parte[i - inizio] = g[i];
            vm.prank(registrant);
            ledger.registerBatch(parte);
            gas += vm.lastFrameGas().gasTotalUsed;
            tx_++;
        }
    }

    /// somma del gas delle getDependencies necessarie alla chiusura transitiva del componente in cima (BFS)
    function _interroga(uint256 n) internal view returns (uint256 gas, uint256 chiamate) {
        bytes32[] memory coda = new bytes32[](n);
        bool[] memory visto = new bool[](n);
        coda[0] = keccak256(bytes(_purl(n - 1)));
        visto[n - 1] = true;
        uint256 testa = 0;
        uint256 coda_ = 1;
        while (testa < coda_) {
            bytes32 id = coda[testa++];
            bytes32[] memory deps = ledger.getDependencies(id);
            gas += vm.lastFrameGas().gasTotalUsed;
            chiamate++;
            for (uint256 i = 0; i < deps.length; i++) {
                for (uint256 j = 0; j < n; j++) {
                    if (!visto[j] && keccak256(bytes(_purl(j))) == deps[i]) {
                        visto[j] = true;
                        coda[coda_++] = deps[i];
                        break;
                    }
                }
            }
        }
    }

    function _archi(BeGrapeLedger.ComponentRegistration[] memory g) internal pure returns (uint256 a) {
        for (uint256 i = 0; i < g.length; i++) a += g[i].deps.length;
    }

    function test_rnf_34_misure_gas() public {
        vm.writeFile(CSV, "forma,componenti,archi,registrazione_lotto_unico,registrazione_lotti_50,transazioni_lotti_50,interrogazione_chiusura,chiamate_getDependencies,propagazione_report,alert\n");
        uint256[4] memory dimensioni = [uint256(10), 50, 100, 200];
        for (uint256 f = 0; f < 2; f++) {
            bool catena = f == 0;
            for (uint256 s = 0; s < 4; s++) _misura(dimensioni[s], catena);
        }
        _confrontoGruppo();
    }

    function _misura(uint256 n, bool catena) internal {
        BeGrapeLedger.ComponentRegistration[] memory g = _grafo(n, catena);
        _nuovo();
        (uint256 unico, ) = _registra(g, n);
        _nuovo();
        (uint256 lotti, uint256 ntx) = _registra(g, 50);
        (uint256 lettura, uint256 chiamate) = _interroga(n);
        if (catena) assertEq(chiamate, n, "nella catena la chiusura della cima contiene tutti i componenti");
        (uint256 propagazione, uint256 alert) = _propaga();
        assertEq(alert, n, "un alert per componente");
        string memory riga = string.concat(catena ? "catena," : "dag,", vm.toString(n), ",", vm.toString(_archi(g)), ",",
            vm.toString(unico), ",", vm.toString(lotti), ",", vm.toString(ntx), ",");
        vm.writeLine(CSV, string.concat(riga, vm.toString(lettura), ",", vm.toString(chiamate), ",",
            vm.toString(propagazione), ",", vm.toString(alert)));
    }

    function _propaga() internal returns (uint256 gas, uint256 alert) {
        vm.recordLogs();
        vm.prank(reporter);
        ledger.report(_purl(0), bytes32("CVE-2026-0001"), BeGrapeLedger.Severity.Critical);
        gas = vm.lastFrameGas().gasTotalUsed;
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == keccak256("Alert(bytes32,bytes32)")) alert++;
        }
    }

    /// confronto con la misura del gruppo: progetto con 100 dipendenze dirette, 101 transazioni contro lotto unico
    function _confrontoGruppo() internal {
        uint256 n = 101;
        BeGrapeLedger.ComponentRegistration[] memory g = new BeGrapeLedger.ComponentRegistration[](n);
        bytes32[] memory tutte = new bytes32[](100);
        for (uint256 i = 0; i < 100; i++) {
            g[i] = BeGrapeLedger.ComponentRegistration(_purl(i), "Apache-2.0", bytes32(0), "", new bytes32[](0));
            tutte[i] = keccak256(bytes(_purl(i)));
        }
        g[100] = BeGrapeLedger.ComponentRegistration(_purl(100), "Apache-2.0", sha256("sbom"), "ipfs://bafy", tutte);
        _nuovo();
        (uint256 singole, uint256 ntx) = _registra(g, 1);
        _nuovo();
        (uint256 unico, ) = _registra(g, n);
        vm.writeLine(CSV, string.concat("stella_gruppo,101,100,", vm.toString(unico), ",", vm.toString(singole), ",",
            vm.toString(ntx), ",,,,"));
    }
}
