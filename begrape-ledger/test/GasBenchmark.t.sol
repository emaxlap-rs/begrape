// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {BeGrapeLedger} from "../src/BeGrapeLedger.sol";

/// rnf-34 (C4): gas di registrazione, interrogazione e propagazione su grafi di 10, 50, 100, 200 componenti.
/// Forme: "catena" (ogni componente dipende dal precedente) e "dag" (seme fisso, in media 3 dipendenze verso
/// componenti precedenti, almeno una: così tutti dipendono dal componente 0, la foglia segnalata).
/// Misure con vm.lastFrameGas() e `isolate = true` (in foundry.toml): ogni scrittura è eseguita come transazione
/// isolata, includendo il costo intrinseco (21.000 + calldata) e gli accessi a freddo; le chiamate `view` sono
/// misurate come esecuzione isolata con accessi a freddo. Ogni misura usa un registro appena distribuito.
/// Scrive docs/gas/misure.csv; la tabella docs/gas/misure.md la genera script/gas-table.sh.
contract GasBenchmark is Test {
    string constant CSV = "../docs/gas/misure.csv";
    address registrant = makeAddr("registrante");
    address reporter = makeAddr("segnalatore");
    BeGrapeLedger ledger;

    function _newLedger() internal {
        ledger = new BeGrapeLedger();
        ledger.grantRole(ledger.REGISTRANT_ROLE(), registrant);
        ledger.grantRole(ledger.REPORTER_ROLE(), reporter);
    }

    function _purl(uint256 i) internal pure returns (string memory) {
        return string.concat("pkg:maven/it.team34.bench/c", vm.toString(i), "@1.0.0?type=jar");
    }

    function _graph(uint256 n, bool isChain) internal pure returns (BeGrapeLedger.ComponentRegistration[] memory graph) {
        graph = new BeGrapeLedger.ComponentRegistration[](n);
        uint256 seed = 42;
        for (uint256 i = 0; i < n; i++) {
            bytes32[] memory deps;
            if (i == 0) {
                deps = new bytes32[](0);
            } else if (isChain) {
                deps = new bytes32[](1);
                deps[0] = keccak256(bytes(_purl(i - 1)));
            } else {
                // da 1 a 5 dipendenze distinte (media 3) tra i componenti precedenti
                seed = uint256(keccak256(abi.encode(seed)));
                uint256 k = 1 + (seed % 5);
                if (k > i) k = i;
                deps = new bytes32[](k);
                uint256 used = 0;
                while (used < k) {
                    seed = uint256(keccak256(abi.encode(seed)));
                    bytes32 dep = keccak256(bytes(_purl(seed % i)));
                    bool duplicate = false;
                    for (uint256 j = 0; j < used; j++) if (deps[j] == dep) duplicate = true;
                    if (!duplicate) deps[used++] = dep;
                }
            }
            graph[i] = BeGrapeLedger.ComponentRegistration(_purl(i), "Apache-2.0", bytes32(0), "", deps);
        }
    }

    function _register(BeGrapeLedger.ComponentRegistration[] memory graph, uint256 batchSize)
        internal
        returns (uint256 gas, uint256 txCount)
    {
        for (uint256 start = 0; start < graph.length; start += batchSize) {
            uint256 end = start + batchSize > graph.length ? graph.length : start + batchSize;
            BeGrapeLedger.ComponentRegistration[] memory batch = new BeGrapeLedger.ComponentRegistration[](end - start);
            for (uint256 i = start; i < end; i++) batch[i - start] = graph[i];
            vm.prank(registrant);
            ledger.registerBatch(batch);
            gas += vm.lastFrameGas().gasTotalUsed;
            txCount++;
        }
    }

    /// somma del gas delle getDependencies necessarie alla chiusura transitiva del componente in cima (BFS)
    function _query(uint256 n) internal view returns (uint256 gas, uint256 calls) {
        bytes32[] memory queue = new bytes32[](n);
        bool[] memory visited = new bool[](n);
        queue[0] = keccak256(bytes(_purl(n - 1)));
        visited[n - 1] = true;
        uint256 head = 0;
        uint256 tail = 1;
        while (head < tail) {
            bytes32 id = queue[head++];
            bytes32[] memory deps = ledger.getDependencies(id);
            gas += vm.lastFrameGas().gasTotalUsed;
            calls++;
            for (uint256 i = 0; i < deps.length; i++) {
                for (uint256 j = 0; j < n; j++) {
                    if (!visited[j] && keccak256(bytes(_purl(j))) == deps[i]) {
                        visited[j] = true;
                        queue[tail++] = deps[i];
                        break;
                    }
                }
            }
        }
    }

    function _edges(BeGrapeLedger.ComponentRegistration[] memory graph) internal pure returns (uint256 count) {
        for (uint256 i = 0; i < graph.length; i++) count += graph[i].deps.length;
    }

    function test_rnf_34_gasBenchmarks() public {
        vm.writeFile(CSV, "forma,componenti,archi,registrazione_lotto_unico,registrazione_lotti_50,transazioni_lotti_50,interrogazione_chiusura,chiamate_getDependencies,propagazione_report,alert\n");
        uint256[4] memory sizes = [uint256(10), 50, 100, 200];
        for (uint256 shape = 0; shape < 2; shape++) {
            bool isChain = shape == 0;
            for (uint256 s = 0; s < 4; s++) _measure(sizes[s], isChain);
        }
        _compareWithGroup();
    }

    function _measure(uint256 n, bool isChain) internal {
        BeGrapeLedger.ComponentRegistration[] memory graph = _graph(n, isChain);
        _newLedger();
        (uint256 singleBatch, ) = _register(graph, n);
        _newLedger();
        (uint256 batched, uint256 txCount) = _register(graph, 50);
        (uint256 queryGas, uint256 calls) = _query(n);
        if (isChain) assertEq(calls, n, "nella catena la chiusura della cima contiene tutti i componenti");
        (uint256 propagation, uint256 alerts) = _propagate();
        assertEq(alerts, n, "un alert per componente");
        string memory row = string.concat(isChain ? "catena," : "dag,", vm.toString(n), ",", vm.toString(_edges(graph)), ",",
            vm.toString(singleBatch), ",", vm.toString(batched), ",", vm.toString(txCount), ",");
        vm.writeLine(CSV, string.concat(row, vm.toString(queryGas), ",", vm.toString(calls), ",",
            vm.toString(propagation), ",", vm.toString(alerts)));
    }

    function _propagate() internal returns (uint256 gas, uint256 alerts) {
        vm.recordLogs();
        vm.prank(reporter);
        ledger.report(_purl(0), bytes32("CVE-2026-0001"), BeGrapeLedger.Severity.Critical);
        gas = vm.lastFrameGas().gasTotalUsed;
        Vm.Log[] memory logs = vm.getRecordedLogs();
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == keccak256("Alert(bytes32,bytes32)")) alerts++;
        }
    }

    /// confronto con la misura del gruppo: progetto con 100 dipendenze dirette, 101 transazioni contro lotto unico
    function _compareWithGroup() internal {
        uint256 n = 101;
        BeGrapeLedger.ComponentRegistration[] memory graph = new BeGrapeLedger.ComponentRegistration[](n);
        bytes32[] memory allDeps = new bytes32[](100);
        for (uint256 i = 0; i < 100; i++) {
            graph[i] = BeGrapeLedger.ComponentRegistration(_purl(i), "Apache-2.0", bytes32(0), "", new bytes32[](0));
            allDeps[i] = keccak256(bytes(_purl(i)));
        }
        graph[100] = BeGrapeLedger.ComponentRegistration(_purl(100), "Apache-2.0", sha256("sbom"), "ipfs://bafy", allDeps);
        _newLedger();
        (uint256 singles, uint256 txCount) = _register(graph, 1);
        _newLedger();
        (uint256 singleBatch, ) = _register(graph, n);
        vm.writeLine(CSV, string.concat("stella_gruppo,101,100,", vm.toString(singleBatch), ",", vm.toString(singles), ",",
            vm.toString(txCount), ",,,,"));
    }
}
