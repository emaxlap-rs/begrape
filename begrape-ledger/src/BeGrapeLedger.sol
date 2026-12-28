// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {SafeCast} from "@openzeppelin/contracts/utils/math/SafeCast.sol";

/// @title Registro BeGrape

contract BeGrapeLedger is AccessControl {

    // Costanti
    bytes32 private constant ALERT_NONCE_SLOT = keccak256("begrape.alert.nonce");

    // Ruoli
    bytes32 public constant REGISTRANT_ROLE = keccak256("REGISTRANT_ROLE");
    bytes32 public constant REPORTER_ROLE = keccak256("REPORTER_ROLE");
    /* da AccessControl
     *       DEFAULT_ADMIN_ROLE
     */

    // Tipi
    enum Severity { Unknown, Negligible, Low, Medium, High, Critical }

    struct Vulnerability {
        bytes32 id;
        address reporter;   // ┐
        uint40 reportedAt;  // |
        Severity severity;  // | 20 + 5 + 1 + 5 + 1 = 32 bytes
        uint40 withdrawnAt; // |
        bool withdrawn;     // ┘
    }

    struct Component {
        address registrant;  // ┐ 20 + 5 = 25 bytes
        uint40 registeredAt; // ┘
        bytes32 sbomHash;
        string purl;
        bytes32[] dependencies;
        bytes32[] dependents;
        Vulnerability[] vulnerabilities;
    }

    struct ComponentRegistration {
        string purl;
        string license;
        bytes32 sbomHash;
        string sbomRef; //riferimento alla SBOM off-chain
        bytes32[] deps;
    }

    // Eventi
    event ComponentRegistered(
        bytes32 indexed componentId,
        address indexed registrant,
        string purl,
        string license,
        bytes32 sbomHash,
        string sbomRef
    );

    event VulnerabilityReported(
        bytes32 indexed componentId,
        bytes32 indexed vulnId,
        address indexed reporter,
        Severity severity,
        string componentPurl
    );

    event VulnerabilityWithdrawn(
        bytes32 indexed componentId,
        bytes32 indexed vulnId,
        address indexed reporter
    );

    event Alert(
        bytes32 indexed componentId,
        bytes32 indexed vulnId,
        string componentPurl,
        string originPurl,
        Severity severity
    );

    /* da AccessControl
     *       RoleGranted
     *       RoleRevoked
     */

    // Errori
    error AlreadyRegistered(bytes32 componentId);
    error DependencyNotRegistered(bytes32 dependency);
    error SelfDependency(bytes32 componentId);
    error DuplicateDependency(bytes32 componentId, bytes32 dependency);
    error NotRegistered(bytes32 id);
    error EmptyVulnId();
    error AlreadyReported(bytes32 componentId, bytes32 vulnId);
    error NotReported(bytes32 componentId, bytes32 vulnId);
    error NotOriginalReporter(bytes32 componentId, bytes32 vulnId);
    error AlreadyWithdrawn(bytes32 componentId, bytes32 vulnId);
    /* da AccessControl
     *       AccessControlUnauthorizedAccount
     */

    // Stato
    uint256 public immutable deployBlock = block.number;

    mapping(bytes32 => Component) private components; // keccak256(bytes(purl)) => Component

    mapping(bytes32 componentId =>
    mapping(bytes32 vulnerabilityId =>
    uint256 indexPlusOne // indice nell'array del componente + 1
    )
    ) private vulnIndex; // utilizzo: vulnIndex[compId][vulnId]

    // Costruttore
    constructor() {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender); // chi distribuisce è admin
    }

    // Interne
    function _register(
        string calldata purl,
        string calldata license,
        bytes32 sbomHash,
        string calldata sbomRef,
        bytes32[] calldata deps,
        bool skipExisting
    ) private returns (bytes32 id, bool created) {
        id = keccak256(bytes(purl));
        Component storage c = components[id];
        if (c.registrant != address(0)) { // controlla se il componente esiste
            if (skipExisting) return (id, false);
            revert AlreadyRegistered(id);
        }
        c.registrant = msg.sender;
        c.registeredAt = SafeCast.toUint40(block.timestamp);
        c.purl = purl;
        if (sbomHash != bytes32(0)) {
            c.sbomHash = sbomHash;
        }
        { // block: libera gli slot dello stack prima dell'emit (evita "stack too deep" con sbomRef)
        // Insieme delle dipendenze già viste (transient storage), solo se possono esserci duplicati
        bytes32 seenKey = deps.length > 1 ? _freshKey() : bytes32(0);
        for (uint256 i = 0; i < deps.length; i++) {
            bytes32 depId = deps[i];
            if (depId == id) { // un ciclo su sé stesso renderebbe il grafo non aciclico
                revert SelfDependency(id);
            }
            Component storage d = components[depId];
            if (d.registrant == address(0)) {
                revert DependencyNotRegistered(depId);
            }
            if (deps.length > 1 && _seen(seenKey, depId)) {
                revert DuplicateDependency(id, depId);
            }
            c.dependencies.push(depId);
            d.dependents.push(id);
        }
        }
        emit ComponentRegistered(id, msg.sender, purl, license, sbomHash, sbomRef);
        created = true;
    }

    function _seen(
        bytes32 key,
        bytes32 node
    ) private returns (bool seen) {
        bytes32 slot = keccak256(abi.encode(key, node));
        assembly {
            seen := tload(slot)
            if iszero(seen) {
                tstore(slot, 1)
            }
        }
    }

    /// @dev Chiave nuova per un insieme di "visti" in _seen: un contatore in transient storage,
    ///      diverso per ogni uso nella stessa transazione (propagazioni e controllo dei duplicati).
    function _freshKey() private returns (bytes32) {
        bytes32 nonceSlot = ALERT_NONCE_SLOT;
        uint256 nonce;
        assembly {
            nonce := tload(nonceSlot)
            tstore(nonceSlot, add(nonce, 1))
        }
        return bytes32(nonce);
    }

    function _grow(bytes32[] memory a) private pure returns (bytes32[] memory b) {
        b = new bytes32[](a.length * 2);
        for (uint256 i = 0; i < a.length; i++) b[i] = a[i];
    }

    function _propagate(
        bytes32 origin,
        bytes32 vulnId,
        string calldata originPurl,
        Severity severity,
        bytes32 key
    ) private {
        bytes32[] memory stack = new bytes32[](32);
        uint256 top = 0;
        _seen(key, origin);
        emit Alert(origin, vulnId, originPurl, originPurl, severity);
        stack[top++] = origin;
        while (top > 0) {
            bytes32 node = stack[--top];
            bytes32[] storage deps = components[node].dependents;
            uint256 n = deps.length;
            for (uint256 i = 0; i < n; i++) {
                bytes32 child = deps[i];
                if (_seen(key, child)) {
                    continue;
                }
                emit Alert(child, vulnId, components[child].purl, originPurl, severity);
                if (top == stack.length) {
                    stack = _grow(stack);
                }
                stack[top++] = child;
            }
        }
    }

    /* da AccessControl
     *       _grantRole(bytes32 role, address account) -> bool
     */

    // Registrazione
    function register(
        string calldata purl,
        string calldata license,
        bytes32 sbomHash,
        string calldata sbomRef,
        bytes32[] calldata deps
    ) external onlyRole(REGISTRANT_ROLE) returns (bytes32 id) {
        (id, ) = _register(purl, license, sbomHash, sbomRef, deps, false);
    }

    function registerBatch(
        ComponentRegistration[] calldata registrations
    ) external onlyRole(REGISTRANT_ROLE) returns (uint256 registered) {
        for (uint256 i = 0; i < registrations.length; i++) {
            ComponentRegistration calldata r = registrations[i];
            (, bool isNew) = _register(r.purl, r.license, r.sbomHash, r.sbomRef, r.deps, true);
            if (isNew) {
                registered++;
            }
        }
    }

    // Segnalazione
    function report(
        string calldata purl,
        bytes32 vulnId,
        Severity severity
    ) external onlyRole(REPORTER_ROLE) {
        bytes32 componentId = keccak256(bytes(purl));
        Component storage c = components[componentId];
        if (c.registrant == address(0)) { // controlla se il componente esiste
            revert NotRegistered(componentId);
        }
        if (vulnId == bytes32(0)) { // controlla se l'id è presente
            revert EmptyVulnId();
        }
        uint256 idx = vulnIndex[componentId][vulnId];
        if (idx != 0 && !c.vulnerabilities[idx - 1].withdrawn) {
            revert AlreadyReported(componentId, vulnId);
        }
        // dopo un ritiro si aggiunge una voce nuova: quella ritirata resta consultabile (rf-08_10)
        c.vulnerabilities.push(Vulnerability({
            id: vulnId,
            reporter: msg.sender,
            reportedAt: SafeCast.toUint40(block.timestamp),
            withdrawnAt: 0,
            severity: severity,
            withdrawn: false
        }));
        vulnIndex[componentId][vulnId] = c.vulnerabilities.length;
        emit VulnerabilityReported(componentId, vulnId, msg.sender, severity, purl);
        _propagate(componentId, vulnId, purl, severity, _freshKey());
    }

    function withdraw(
        string calldata purl,
        bytes32 vulnId
    ) external onlyRole(REPORTER_ROLE) {
        bytes32 componentId = keccak256(bytes(purl));
        uint256 idx = vulnIndex[componentId][vulnId];
        if (idx == 0) {
            revert NotReported(componentId, vulnId);
        }
        Vulnerability storage v = components[componentId].vulnerabilities[idx - 1];
        if (v.reporter != msg.sender) {
            revert NotOriginalReporter(componentId, vulnId);
        }
        if (v.withdrawn) {
            revert AlreadyWithdrawn(componentId, vulnId);
        }
        v.withdrawn = true;
        v.withdrawnAt = SafeCast.toUint40(block.timestamp);

        emit VulnerabilityWithdrawn(componentId, vulnId, msg.sender);
    }

    // Views
    function isRegistered(
        bytes32 id
    ) external view returns (bool) {
        return components[id].registrant != address(0);
    }

    function isReported(
        bytes32 componentId,
        bytes32 vulnId
    ) external view returns (bool) {
        uint256 idx = vulnIndex[componentId][vulnId];
        return idx != 0 && !components[componentId].vulnerabilities[idx - 1].withdrawn;
    }

    function getComponent(
        bytes32 id
    ) external view returns (
        address registrant,
        uint40 registeredAt,
        bytes32 sbomHash
    ) {
        Component storage c = components[id];
        if (c.registrant == address(0)) {
            revert NotRegistered(id);
        }
        return (c.registrant, c.registeredAt, c.sbomHash);
    }

    function getDependencies(
        bytes32 id
    ) external view returns (bytes32[] memory) {
        return components[id].dependencies;
    }

    function getDependentsCount(
        bytes32 id
    ) external view returns (uint256) {
        return components[id].dependents.length;
    }

    function firstDependentSince(
        bytes32 id,
        uint40 since
    ) external view returns (uint256 lo) {
        bytes32[] storage deps = components[id].dependents;
        uint256 hi = deps.length;
        while (lo < hi) {
            uint256 mid = (lo + hi) / 2;
            if (components[deps[mid]].registeredAt < since) {
                lo = mid + 1;
            }
            else hi = mid;
        }
    }

    function getDependents(
        bytes32 id,
        uint256 offset,
        uint256 limit
    ) external view returns (bytes32[] memory page) {
        bytes32[] storage all = components[id].dependents;
        if (offset >= all.length) {
            return new bytes32[](0);
        }
        // offset < all.length qui, quindi la sottrazione è sicura e offset + limit non va in overflow
        uint256 end = limit > all.length - offset ? all.length : offset + limit;
        page = new bytes32[](end - offset);
        for (uint256 i = offset; i < end; i++) {
            page[i - offset] = all[i];
        }
    }

    function getVulnerabilities(
        bytes32 id
    ) external view returns (Vulnerability[] memory) {
        return components[id].vulnerabilities;
    }
}
