// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {BeGrapeLedger} from "../src/BeGrapeLedger.sol";
import {IAccessControl} from "@openzeppelin/contracts/access/IAccessControl.sol";

contract BeGrapeLedgerTest is Test {
    BeGrapeLedger ledger;
    address admin = address(this);
    address registrant = makeAddr("registrant");
    address reporter = makeAddr("reporter");
    address reporter2 = makeAddr("reporter2");
    address stranger = makeAddr("stranger");

    bytes32 constant CVE = bytes32("CVE-2021-44228");

    function setUp() public {
        ledger = new BeGrapeLedger();
        ledger.grantRole(ledger.REGISTRANT_ROLE(), registrant);
        ledger.grantRole(ledger.REPORTER_ROLE(), reporter);
        ledger.grantRole(ledger.REPORTER_ROLE(), reporter2);
    }

    // --- funzioni di supporto ---

    function _id(string memory purl) internal pure returns (bytes32) {
        return keccak256(bytes(purl));
    }

    function _reg(string memory purl, bytes32[] memory deps) internal returns (bytes32) {
        vm.prank(registrant);
        return ledger.register(purl, "Apache-2.0", bytes32(0), "", deps);
    }

    function _none() internal pure returns (bytes32[] memory) {
        return new bytes32[](0);
    }

    function _one(bytes32 a) internal pure returns (bytes32[] memory d) {
        d = new bytes32[](1);
        d[0] = a;
    }

    function _two(bytes32 a, bytes32 b) internal pure returns (bytes32[] memory d) {
        d = new bytes32[](2);
        d[0] = a;
        d[1] = b;
    }

    function _input(string memory purl, bytes32[] memory deps)
        internal
        pure
        returns (BeGrapeLedger.ComponentRegistration memory)
    {
        return BeGrapeLedger.ComponentRegistration(purl, "MIT", bytes32(0), "", deps);
    }

    /// catena a quattro livelli: a -> b -> c -> d
    function _chain() internal returns (bytes32 a, bytes32 b, bytes32 c, bytes32 d) {
        d = _reg("pkg:maven/x/d@1.0.0", _none());
        c = _reg("pkg:maven/x/c@1.0.0", _one(d));
        b = _reg("pkg:maven/x/b@1.0.0", _one(c));
        a = _reg("pkg:maven/x/a@1.0.0", _one(b));
    }

    function _alertsOf(Vm.Log[] memory logs) internal pure returns (bytes32[] memory out, uint256 n) {
        out = new bytes32[](logs.length);
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].topics[0] == BeGrapeLedger.Alert.selector) out[n++] = logs[i].topics[1];
        }
    }

    // --- registrazione ---

    function test_rf_06_01_registrationStoresFields() public {
        bytes32 dep = _reg("pkg:maven/x/dep@1.0.0", _none());
        bytes32 hash = sha256("sbom");
        vm.warp(1_700_000_000);
        vm.expectEmit(true, true, false, true);
        emit BeGrapeLedger.ComponentRegistered(
            _id("pkg:maven/x/app@1.0.0"), registrant, "pkg:maven/x/app@1.0.0", "Apache-2.0", hash, "ipfs://bafy"
        );
        vm.prank(registrant);
        bytes32 id = ledger.register("pkg:maven/x/app@1.0.0", "Apache-2.0", hash, "ipfs://bafy", _one(dep));

        assertEq(id, _id("pkg:maven/x/app@1.0.0"));
        (address r, uint40 at, bytes32 h) = ledger.getComponent(id);
        assertEq(r, registrant);
        assertEq(at, 1_700_000_000);
        assertEq(h, hash);
        assertEq(ledger.getDependencies(id), _one(dep));
        assertTrue(ledger.isRegistered(id));
    }

    function test_rf_06_06_sbomRefInEvent() public {
        bytes32 hx = sha256("x"); // sha256 è una precompilata: va calcolata prima di vm.prank
        vm.recordLogs();
        vm.prank(registrant);
        ledger.register("pkg:maven/x/app@1.0.0", "", hx, "ipfs://bafyabc", _none());
        Vm.Log[] memory logs = vm.getRecordedLogs();
        (, , bytes32 h, string memory ref) = abi.decode(logs[0].data, (string, string, bytes32, string));
        assertEq(h, sha256("x"));
        assertEq(ref, "ipfs://bafyabc");
    }

    function test_rf_06_02_registerRejectsExistingPurl() public {
        bytes32 id = _reg("pkg:maven/x/a@1.0.0", _none());
        vm.prank(registrant);
        vm.expectRevert(abi.encodeWithSelector(BeGrapeLedger.AlreadyRegistered.selector, id));
        ledger.register("pkg:maven/x/a@1.0.0", "MIT", bytes32(0), "", _none());
    }

    function test_rf_06_03_missingDependencyRevertsBatch() public {
        BeGrapeLedger.ComponentRegistration[] memory batch = new BeGrapeLedger.ComponentRegistration[](2);
        batch[0] = _input("pkg:maven/x/ok@1.0.0", _none());
        batch[1] = _input("pkg:maven/x/ko@1.0.0", _one(_id("pkg:maven/x/missing@1.0.0")));
        vm.prank(registrant);
        vm.expectRevert(
            abi.encodeWithSelector(BeGrapeLedger.DependencyNotRegistered.selector, _id("pkg:maven/x/missing@1.0.0"))
        );
        ledger.registerBatch(batch);
        assertFalse(ledger.isRegistered(_id("pkg:maven/x/ok@1.0.0")), "the whole batch must revert");
    }

    function test_rf_06_04_dependenciesComeFirstInBatch() public {
        BeGrapeLedger.ComponentRegistration[] memory batch = new BeGrapeLedger.ComponentRegistration[](2);
        batch[0] = _input("pkg:maven/x/lib@1.0.0", _none());
        batch[1] = _input("pkg:maven/x/app@1.0.0", _one(_id("pkg:maven/x/lib@1.0.0")));
        vm.prank(registrant);
        assertEq(ledger.registerBatch(batch), 2);
        assertEq(ledger.getDependentsCount(_id("pkg:maven/x/lib@1.0.0")), 1);
    }

    function test_rf_06_07_repeatedBatchWithoutDuplicates() public {
        BeGrapeLedger.ComponentRegistration[] memory batch = new BeGrapeLedger.ComponentRegistration[](2);
        batch[0] = _input("pkg:maven/x/lib@1.0.0", _none());
        batch[1] = _input("pkg:maven/x/app@1.0.0", _one(_id("pkg:maven/x/lib@1.0.0")));
        vm.startPrank(registrant);
        assertEq(ledger.registerBatch(batch), 2);
        assertEq(ledger.registerBatch(batch), 0);
        vm.stopPrank();
        assertEq(ledger.getDependentsCount(_id("pkg:maven/x/lib@1.0.0")), 1, "no duplicate edge");
    }

    function test_rf_06_11_dependencyWithoutSbomIsReused() public {
        bytes32 lib = _reg("pkg:maven/x/lib@1.0.0", _none());
        (, , bytes32 h) = ledger.getComponent(lib);
        assertEq(h, bytes32(0));
        BeGrapeLedger.ComponentRegistration[] memory batch = new BeGrapeLedger.ComponentRegistration[](1);
        batch[0] = _input("pkg:maven/x/lib@1.0.0", _none());
        vm.prank(registrant);
        assertEq(ledger.registerBatch(batch), 0);
    }

    function test_rf_11_03_hashUnchangedAfterReregistration() public {
        bytes32 h1 = sha256("v1");
        BeGrapeLedger.ComponentRegistration[] memory batch = new BeGrapeLedger.ComponentRegistration[](1);
        batch[0] = BeGrapeLedger.ComponentRegistration("pkg:maven/x/app@1.0.0", "", sha256("v2"), "ipfs://b", _none());
        vm.prank(registrant);
        bytes32 id = ledger.register("pkg:maven/x/app@1.0.0", "", h1, "ipfs://a", _none());
        vm.prank(registrant);
        ledger.registerBatch(batch);
        (, , bytes32 h) = ledger.getComponent(id);
        assertEq(h, h1);
    }

    function test_selfDependencyRejected() public {
        vm.prank(registrant);
        vm.expectRevert(abi.encodeWithSelector(BeGrapeLedger.SelfDependency.selector, _id("pkg:maven/x/a@1")));
        ledger.register("pkg:maven/x/a@1", "", bytes32(0), "", _one(_id("pkg:maven/x/a@1")));
    }

    function test_duplicateDependencyRejected() public {
        bytes32 d = _reg("pkg:maven/x/d@1", _none());
        vm.prank(registrant);
        vm.expectRevert(abi.encodeWithSelector(BeGrapeLedger.DuplicateDependency.selector, _id("pkg:maven/x/a@1"), d));
        ledger.register("pkg:maven/x/a@1", "", bytes32(0), "", _two(d, d));
    }

    // --- ruoli ---

    function test_rf_12_01_registrationWithoutRoleRejected() public {
        bytes32 role = ledger.REGISTRANT_ROLE();
        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, role)
        );
        ledger.register("pkg:maven/x/a@1", "", bytes32(0), "", _none());

        vm.prank(stranger);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, stranger, role)
        );
        ledger.registerBatch(new BeGrapeLedger.ComponentRegistration[](0));
    }

    function test_rf_12_02_reportWithoutRoleRejected() public {
        _reg("pkg:maven/x/a@1", _none());
        bytes32 role = ledger.REPORTER_ROLE();
        vm.startPrank(registrant);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, registrant, role)
        );
        ledger.report("pkg:maven/x/a@1", CVE, BeGrapeLedger.Severity.High);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, registrant, role)
        );
        ledger.withdraw("pkg:maven/x/a@1", CVE);
        vm.stopPrank();
    }

    function test_rf_12_03_writesAssociatedWithAccount() public {
        vm.warp(1_700_000_000);
        bytes32 id = _reg("pkg:maven/x/a@1", _none());
        (address r, uint40 at, ) = ledger.getComponent(id);
        assertEq(r, registrant);
        assertEq(at, 1_700_000_000);

        vm.warp(1_800_000_000);
        vm.expectEmit(true, true, true, true);
        emit BeGrapeLedger.VulnerabilityReported(id, CVE, reporter, BeGrapeLedger.Severity.Low, "pkg:maven/x/a@1");
        vm.prank(reporter);
        ledger.report("pkg:maven/x/a@1", CVE, BeGrapeLedger.Severity.Low);
        BeGrapeLedger.Vulnerability[] memory v = ledger.getVulnerabilities(id);
        assertEq(v[0].reporter, reporter);
        assertEq(v[0].reportedAt, 1_800_000_000);

        vm.warp(1_900_000_000);
        vm.expectEmit(true, true, true, true);
        emit BeGrapeLedger.VulnerabilityWithdrawn(id, CVE, reporter);
        vm.prank(reporter);
        ledger.withdraw("pkg:maven/x/a@1", CVE);
        assertEq(ledger.getVulnerabilities(id)[0].withdrawnAt, 1_900_000_000);
    }

    function test_rf_13_04_deployerIsAdministrator() public view {
        assertTrue(ledger.hasRole(ledger.DEFAULT_ADMIN_ROLE(), admin));
        assertFalse(ledger.hasRole(ledger.DEFAULT_ADMIN_ROLE(), registrant));
    }

    function test_rf_13_01_rf_13_02_grantAndRevoke() public {
        bytes32 role = ledger.REGISTRANT_ROLE();
        vm.expectEmit(true, true, true, true);
        emit IAccessControl.RoleGranted(role, stranger, admin);
        ledger.grantRole(role, stranger);
        assertTrue(ledger.hasRole(role, stranger));
        vm.expectEmit(true, true, true, true);
        emit IAccessControl.RoleRevoked(role, stranger, admin);
        ledger.revokeRole(role, stranger);
        assertFalse(ledger.hasRole(role, stranger));
    }

    function test_rf_13_03_onlyAdministratorManagesRoles() public {
        bytes32 role = ledger.REGISTRANT_ROLE();
        bytes32 adminRole = ledger.DEFAULT_ADMIN_ROLE();
        vm.prank(registrant);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, registrant, adminRole)
        );
        ledger.grantRole(role, stranger);
        vm.prank(registrant);
        vm.expectRevert(
            abi.encodeWithSelector(IAccessControl.AccessControlUnauthorizedAccount.selector, registrant, adminRole)
        );
        ledger.revokeRole(role, reporter);
    }

    function test_rf_13_05_revocationDoesNotAlterData() public {
        bytes32 id = _reg("pkg:maven/x/a@1", _none());
        vm.prank(reporter);
        ledger.report("pkg:maven/x/a@1", CVE, BeGrapeLedger.Severity.High);
        ledger.revokeRole(ledger.REGISTRANT_ROLE(), registrant);
        ledger.revokeRole(ledger.REPORTER_ROLE(), reporter);
        (address r, , ) = ledger.getComponent(id);
        assertEq(r, registrant);
        assertTrue(ledger.isReported(id, CVE));
        assertEq(ledger.getVulnerabilities(id)[0].reporter, reporter);
    }

    // --- letture ---

    function test_rf_07_06_unregisteredComponent() public {
        bytes32 id = _id("pkg:maven/x/ghost@1");
        assertFalse(ledger.isRegistered(id));
        vm.expectRevert(abi.encodeWithSelector(BeGrapeLedger.NotRegistered.selector, id));
        ledger.getComponent(id);
    }

    function test_rf_07_07_readsWithoutRole() public {
        (bytes32 a, bytes32 b, , bytes32 d) = _chain();
        vm.startPrank(stranger);
        assertTrue(ledger.isRegistered(a));
        ledger.getComponent(a);
        assertEq(ledger.getDependencies(a), _one(b));
        assertEq(ledger.getDependentsCount(b), 1);
        assertEq(ledger.getDependents(b, 0, 10), _one(a));
        assertEq(ledger.getVulnerabilities(d).length, 0);
        assertFalse(ledger.isReported(d, CVE));
        vm.stopPrank();
    }

    function test_rf_07_04_paginatedDependents() public {
        bytes32 lib = _reg("pkg:maven/x/lib@1", _none());
        bytes32 a1 = _reg("pkg:maven/x/a1@1", _one(lib));
        bytes32 a2 = _reg("pkg:maven/x/a2@1", _one(lib));
        bytes32 a3 = _reg("pkg:maven/x/a3@1", _one(lib));
        assertEq(ledger.getDependents(lib, 0, 2), _two(a1, a2));
        assertEq(ledger.getDependents(lib, 2, 2), _one(a3));
        assertEq(ledger.getDependents(lib, 5, 2).length, 0);
    }

    function test_firstDependentSince() public {
        bytes32 lib = _reg("pkg:maven/x/lib@1", _none());
        vm.warp(100);
        _reg("pkg:maven/x/a1@1", _one(lib));
        vm.warp(200);
        _reg("pkg:maven/x/a2@1", _one(lib));
        assertEq(ledger.firstDependentSince(lib, 150), 1);
        assertEq(ledger.firstDependentSince(lib, 0), 0);
        assertEq(ledger.firstDependentSince(lib, 300), 2);
    }

    // --- segnalazione e propagazione ---

    function test_rf_08_01_rf_08_02_reportStoresVulnerability() public {
        bytes32 id = _reg("pkg:maven/x/a@1", _none());
        vm.prank(reporter);
        ledger.report("pkg:maven/x/a@1", CVE, BeGrapeLedger.Severity.Critical);
        assertTrue(ledger.isReported(id, CVE));
        BeGrapeLedger.Vulnerability[] memory v = ledger.getVulnerabilities(id);
        assertEq(v.length, 1);
        assertEq(v[0].id, CVE);
        assertEq(uint8(v[0].severity), uint8(BeGrapeLedger.Severity.Critical));
        assertFalse(v[0].withdrawn);
    }

    function test_rf_08_01_unregisteredComponentRejected() public {
        vm.prank(reporter);
        vm.expectRevert(abi.encodeWithSelector(BeGrapeLedger.NotRegistered.selector, _id("pkg:maven/x/no@1")));
        ledger.report("pkg:maven/x/no@1", CVE, BeGrapeLedger.Severity.High);
    }

    function test_rf_08_01_emptyIdRejected() public {
        _reg("pkg:maven/x/a@1", _none());
        vm.prank(reporter);
        vm.expectRevert(BeGrapeLedger.EmptyVulnId.selector);
        ledger.report("pkg:maven/x/a@1", bytes32(0), BeGrapeLedger.Severity.High);
    }

    function test_rf_08_03_rf_08_04_alertPropagatesAcrossFourLevelChain() public {
        (bytes32 a, bytes32 b, bytes32 c, bytes32 d) = _chain();
        vm.recordLogs();
        vm.prank(reporter);
        ledger.report("pkg:maven/x/d@1.0.0", CVE, BeGrapeLedger.Severity.High);
        (bytes32[] memory got, uint256 n) = _alertsOf(vm.getRecordedLogs());
        assertEq(n, 4);
        assertEq(got[0], d, "the first alert is for the reported component");
        assertEq(got[1], c);
        assertEq(got[2], b);
        assertEq(got[3], a);
    }

    function test_rf_08_04_alertCarriesPurlsIdAndSeverity() public {
        (, , bytes32 c, bytes32 d) = _chain();
        vm.recordLogs();
        vm.prank(reporter);
        ledger.report("pkg:maven/x/d@1.0.0", CVE, BeGrapeLedger.Severity.High);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        // logs[0] è VulnerabilityReported; seguono il componente segnalato e il primo colpito
        _assertAlert(logs[1], d, "pkg:maven/x/d@1.0.0");
        _assertAlert(logs[2], c, "pkg:maven/x/c@1.0.0");
    }

    function _assertAlert(Vm.Log memory log, bytes32 id, string memory purl) internal pure {
        assertEq(log.topics[0], BeGrapeLedger.Alert.selector);
        assertEq(log.topics[1], id);
        assertEq(log.topics[2], CVE);
        (string memory component, string memory origin, BeGrapeLedger.Severity severity) =
            abi.decode(log.data, (string, string, BeGrapeLedger.Severity));
        assertEq(component, purl);
        assertEq(origin, "pkg:maven/x/d@1.0.0");
        assertEq(uint8(severity), uint8(BeGrapeLedger.Severity.High));
    }

    function test_rf_08_05_diamondEmitsOneAlertPerNode() public {
        bytes32 d = _reg("pkg:maven/x/d@1", _none());
        bytes32 b = _reg("pkg:maven/x/b@1", _one(d));
        bytes32 c = _reg("pkg:maven/x/c@1", _one(d));
        bytes32 a = _reg("pkg:maven/x/a@1", _two(b, c));
        vm.recordLogs();
        vm.prank(reporter);
        ledger.report("pkg:maven/x/d@1", CVE, BeGrapeLedger.Severity.Medium);
        (bytes32[] memory got, uint256 n) = _alertsOf(vm.getRecordedLogs());
        assertEq(n, 4);
        uint256 seenA;
        for (uint256 i = 0; i < n; i++) if (got[i] == a) seenA++;
        assertEq(seenA, 1);
    }

    function test_rf_08_07_duplicateReportRejected() public {
        bytes32 id = _reg("pkg:maven/x/a@1", _none());
        vm.prank(reporter);
        ledger.report("pkg:maven/x/a@1", CVE, BeGrapeLedger.Severity.High);
        vm.prank(reporter2);
        vm.expectRevert(abi.encodeWithSelector(BeGrapeLedger.AlreadyReported.selector, id, CVE));
        ledger.report("pkg:maven/x/a@1", CVE, BeGrapeLedger.Severity.High);
    }

    function test_rf_08_10_withdrawAndReportAgain() public {
        bytes32 id = _reg("pkg:maven/x/a@1", _none());
        vm.prank(reporter);
        ledger.report("pkg:maven/x/a@1", CVE, BeGrapeLedger.Severity.High);

        vm.prank(reporter2);
        vm.expectRevert(abi.encodeWithSelector(BeGrapeLedger.NotOriginalReporter.selector, id, CVE));
        ledger.withdraw("pkg:maven/x/a@1", CVE);

        vm.warp(5000);
        vm.expectEmit(true, true, true, true);
        emit BeGrapeLedger.VulnerabilityWithdrawn(id, CVE, reporter);
        vm.prank(reporter);
        ledger.withdraw("pkg:maven/x/a@1", CVE);
        assertFalse(ledger.isReported(id, CVE));
        BeGrapeLedger.Vulnerability[] memory v = ledger.getVulnerabilities(id);
        assertTrue(v[0].withdrawn);
        assertEq(v[0].withdrawnAt, 5000);

        vm.prank(reporter);
        vm.expectRevert(abi.encodeWithSelector(BeGrapeLedger.AlreadyWithdrawn.selector, id, CVE));
        ledger.withdraw("pkg:maven/x/a@1", CVE);

        // segnalare di nuovo aggiunge una voce: quella ritirata resta consultabile
        vm.warp(6000);
        vm.prank(reporter2);
        ledger.report("pkg:maven/x/a@1", CVE, BeGrapeLedger.Severity.Low);
        v = ledger.getVulnerabilities(id);
        assertEq(v.length, 2);
        assertEq(v[0].reporter, reporter);
        assertTrue(v[0].withdrawn);
        assertEq(v[0].withdrawnAt, 5000);
        assertEq(v[1].reporter, reporter2);
        assertEq(v[1].reportedAt, 6000);
        assertFalse(v[1].withdrawn);
        assertTrue(ledger.isReported(id, CVE));

        // l'indice punta all'ultima voce: niente doppioni, e il ritiro tocca solo quella
        vm.prank(reporter);
        vm.expectRevert(abi.encodeWithSelector(BeGrapeLedger.AlreadyReported.selector, id, CVE));
        ledger.report("pkg:maven/x/a@1", CVE, BeGrapeLedger.Severity.Low);
        vm.prank(reporter2);
        ledger.withdraw("pkg:maven/x/a@1", CVE);
        assertFalse(ledger.isReported(id, CVE));
        assertEq(ledger.getVulnerabilities(id)[0].withdrawnAt, 5000);
    }

    function test_rf_08_10_withdrawingUnreportedVulnerabilityRejected() public {
        bytes32 id = _reg("pkg:maven/x/a@1", _none());
        vm.prank(reporter);
        vm.expectRevert(abi.encodeWithSelector(BeGrapeLedger.NotReported.selector, id, CVE));
        ledger.withdraw("pkg:maven/x/a@1", CVE);
    }

    function test_rf_08_09_componentRegisteredAfterReportIsAffected() public {
        bytes32 d = _reg("pkg:maven/x/d@1", _none());
        vm.prank(reporter);
        ledger.report("pkg:maven/x/d@1", CVE, BeGrapeLedger.Severity.High);
        bytes32 a = _reg("pkg:maven/x/a@1", _one(d));
        // lo stato "affected" si ricava in lettura dalla chiusura delle dipendenze
        bytes32[] memory deps = ledger.getDependencies(a);
        assertTrue(ledger.isReported(deps[0], CVE));
    }

    function test_propagationBeyondInitialStackCapacity() public {
        bytes32 lib = _reg("pkg:maven/x/lib@1", _none());
        for (uint256 i = 0; i < 40; i++) {
            _reg(string.concat("pkg:maven/x/a", vm.toString(i), "@1"), _one(lib));
        }
        vm.recordLogs();
        vm.prank(reporter);
        ledger.report("pkg:maven/x/lib@1", CVE, BeGrapeLedger.Severity.High);
        (, uint256 n) = _alertsOf(vm.getRecordedLogs());
        assertEq(n, 41);
    }

    function test_twoReportsInSameTransactionUseDistinctSeenSets() public {
        (,,, bytes32 d) = _chain();
        DoubleReportCaller helper = new DoubleReportCaller(ledger);
        ledger.grantRole(ledger.REPORTER_ROLE(), address(helper));
        vm.recordLogs();
        helper.reportTwice("pkg:maven/x/d@1.0.0");
        (, uint256 n) = _alertsOf(vm.getRecordedLogs());
        assertEq(n, 8, "each report propagates through the entire chain");
        assertTrue(ledger.isReported(d, bytes32("CVE-2")));
    }

    // --- fuzz ---

    /// Grafo casuale costruito in ordine topologico: ogni nodo dipende da nodi precedenti.
    /// Segnalare il nodo 0 deve emettere esattamente un alert per ogni nodo che lo raggiunge.
    function testFuzz_propagationOnRandomDag(uint256 seed, uint8 size) public {
        uint256 n = bound(size, 3, 25);
        bytes32[] memory ids = new bytes32[](n);
        bool[] memory reaches = new bool[](n);

        ids[0] = _reg("pkg:maven/f/n0@1", _none());
        reaches[0] = true;

        // Radice indipendente: non deve ricevere alert per una segnalazione sul nodo 0.
        ids[1] = _reg("pkg:maven/f/n1@1", _none());
        reaches[1] = false;

        for (uint256 i = 2; i < n; i++) {
            uint256 r = uint256(keccak256(abi.encode(seed, i)));
            uint256 x = r % i;
            uint256 y = (r >> 128) % i;
            bytes32[] memory deps = x == y ? _one(ids[x]) : _two(ids[x], ids[y]);
            ids[i] = _reg(string.concat("pkg:maven/f/n", vm.toString(i), "@1"), deps);
            reaches[i] = reaches[x] || reaches[y];
        }
        vm.recordLogs();
        vm.prank(reporter);
        ledger.report("pkg:maven/f/n0@1", CVE, BeGrapeLedger.Severity.High);
        (bytes32[] memory got, uint256 m) = _alertsOf(vm.getRecordedLogs());
        uint256 expected;
        for (uint256 i = 0; i < n; i++) {
            uint256 count;
            for (uint256 j = 0; j < m; j++) if (got[j] == ids[i]) count++;
            assertEq(count, reaches[i] ? 1 : 0);
            if (reaches[i]) expected++;
        }
        assertEq(m, expected);
    }

    /// L'ordine di registrazione dei rami indipendenti non cambia l'insieme degli alert.
    function testFuzz_registrationOrderDoesNotChangeAlerts(bool invert) public {
        bytes32 d = _reg("pkg:maven/x/d@1", _none());
        if (invert) {
            _reg("pkg:maven/x/c@1", _one(d));
            _reg("pkg:maven/x/b@1", _one(d));
        } else {
            _reg("pkg:maven/x/b@1", _one(d));
            _reg("pkg:maven/x/c@1", _one(d));
        }
        _reg("pkg:maven/x/a@1", _two(_id("pkg:maven/x/b@1"), _id("pkg:maven/x/c@1")));
        vm.recordLogs();
        vm.prank(reporter);
        ledger.report("pkg:maven/x/d@1", CVE, BeGrapeLedger.Severity.High);
        (, uint256 m) = _alertsOf(vm.getRecordedLogs());
        assertEq(m, 4);
    }
}

/// Contratto di supporto: due segnalazioni nella stessa transazione.
contract DoubleReportCaller {
    BeGrapeLedger ledger;

    constructor(BeGrapeLedger l) {
        ledger = l;
    }

    function reportTwice(string calldata purl) external {
        ledger.report(purl, bytes32("CVE-1"), BeGrapeLedger.Severity.High);
        ledger.report(purl, bytes32("CVE-2"), BeGrapeLedger.Severity.High);
    }
}
