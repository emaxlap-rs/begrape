# Note di implementazione

Scelte prese durante l'implementazione, riconciliazione tra il contratto del gruppo e la specifica di `CLAUDE.md`, punti aperti dei diagrammi UML risolti, limiti noti.

## 1. Contratto esistente ↔ §5.2 ↔ requisiti

Il contratto del gruppo è `src/smart-contract/BeGrapeLedger.sol` ed è la fonte di verità. La libreria Java si adatta a lui.

| §5.2 (proposta) | `BeGrapeLedger` (gruppo) | Requisito | Esito |
|---|---|---|---|
| `register(ComponentInput)` → `AlreadyRegistered` | `register(purl, license, sbomHash, sbomRef, deps)` → `AlreadyRegistered` | rf-06_02 | ok (parametri separati invece della struct) |
| `registerBatch` salta i già registrati | `registerBatch(ComponentRegistration[])`, salta i già registrati, restituisce i nuovi | rf-06_07, rf-06_11 | ok |
| `DependencyNotRegistered` → revert del batch | uguale | rf-06_03 | ok |
| — | `SelfDependency`, `DuplicateDependency` | — | in più: il grafo resta aciclico e senza archi doppi |
| `sbomRef` nella struct del componente | **mancava** | rf-06_05, rf-06_06 | **aggiunto** (vedi §2) come campo di `ComponentRegistration`, parametro di `register` e campo dell'evento `ComponentRegistered` |
| `Component.purl`, `license` in storage | solo nell'evento `ComponentRegistered` | rf-06_01, rf-07_01 | ok: scelta del gruppo per risparmiare gas; la libreria li legge dai log |
| `getComponent(id)` con `exists=false` | `getComponent(id)` fa revert `NotRegistered`; `isRegistered(id)` | rf-07_06 | ok: la libreria chiama prima `isRegistered` |
| `getDependents(id)` | `getDependents(id, offset, limit)` paginato + `getDependentsCount(id)` | rf-07_04 | ok |
| `firstDependentSince` | in più | — | non usato dalla libreria (serve a una futura ripresa, rf-08_06, fuori perimetro) |
| `componentCount`/`componentIdAt` | **assenti** | rf-14_01 | non aggiunti: la riscansione elenca i componenti dai log `ComponentRegistered` (stessa informazione, nessuna modifica al contratto) |
| `idOf(purl)` | assente | — | la libreria calcola `keccak256(purl)` con `Hash.sha3` |
| `Severity {Low..Critical}` | `Severity {Unknown, Negligible, Low, Medium, High, Critical}` | rf-08_01 | ok: il gruppo ha esteso rf-08_01 a sei livelli (changelog 01/12). La libreria segnala solo low–critical, come da §6.8; il contratto accetta anche gli altri |
| `report(bytes32 componentId, string vulnId, s)` | `report(string purl, bytes32 vulnId, s)` | rf-08_01 | ok: `vulnId` è l'id **in ASCII allineato a sinistra** in un `bytes32` (note del gruppo), quindi è reversibile e ≤ 32 caratteri. Id più lunghi → `IdentificativoNonValidoException` |
| `withdraw(componentId, vulnId)` | `withdraw(purl, vulnId)`; errori `NotReported`, `NotOriginalReporter`, `AlreadyWithdrawn` | rf-08_10 | ok |
| `ComponentNotRegistered` | `NotRegistered` | rf-08_01, rf-05_03 | ok, solo nome diverso |
| `EmptyPurl` | assente; c'è `EmptyVulnId` | rnf-13 | il purl lo valida la libreria prima della transazione |
| `Alert(affected, origin, affectedPurl, originPurl, vulnId, severity)` | `Alert(componentId, vulnId)` | rf-08_04, rf-09_02 | ok: scelta del gruppo («la libreria le ricava dalla segnalazione nella stessa transazione»). La libreria legge la ricevuta della transazione dell'`Alert`, vi trova `VulnerabilityReported` (origine, gravità, purl d'origine) e risolve il purl colpito dai log di registrazione |
| `VulnerabilityReported(..., timestamp)` | senza timestamp; il momento è quello del blocco | rf-12_03 | ok |
| propagazione BFS con `bool[] visited` in memoria | DFS iterativa con insieme dei visitati in **transient storage** (`tload`/`tstore`) | rf-08_03, rf-08_05 | ok, e non serve l'array `ids` |
| `AccessControl` OZ, deployer admin | uguale | rf-13_01–05 | ok |
| non aggiornabile | niente proxy, `delegatecall`, `selfdestruct`, nessun setter di hash/purl | rnf-33, rf-11_03 | ok (ispezione + test rf-11_03) |
| `pragma ^0.9.0` | — | — | **modificato** in `^0.8.28` (vedi §2) |

## 2. Modifiche al contratto

1. **`pragma solidity ^0.9.0` → `^0.8.28`.** Con `^0.9.0` il contratto non compila: OpenZeppelin 5.x (anche l'ultima, 5.7.0) dichiara `pragma ^0.8.20`, incompatibile con 0.9. 0.8.28 è la versione con cui il gruppo ha misurato il gas (note del contratto); `tload`/`tstore` richiedono ≥ 0.8.24 ed EVM `cancun`. `foundry.toml` fissa `solc_version = "0.8.28"`, ottimizzatore spento come nelle misure del gruppo.
2. **Riferimento alla SBOM (`sbomRef`).** rf-06_06 chiede hash **e riferimento** per il progetto e le note del gruppo dicono «deve memorizzare l'URL alla SBOM»; il contratto memorizzava solo l'hash. Il test `test_rf_06_06_riferimentoSbomNellEvento` non compilava. Aggiunto `string sbomRef` a `ComponentRegistration`, a `register` e all'evento `ComponentRegistered`, **senza** scriverlo in storage, coerentemente con la scelta del gruppo per purl e licenza (meno gas; il dato resta immutabile nei log). Per non superare il limite di stack di solc senza `via-ir` le variabili del ciclo sulle dipendenze sono racchiuse in un blocco `{ }`: nessun cambiamento di logica.

Nessun'altra modifica: tutti gli altri requisiti Must sono coperti dal contratto così com'è (34 test, 100% righe).

## 3. Dipendenze del contratto

OpenZeppelin 5.7.0 (solo `AccessControl` e le sue 4 dipendenze) e forge-std v1.11.0 sono **copiati** in `src/smart-contract/lib/` invece di essere sottomoduli git: un clone pulito compila senza `git submodule update` e senza rete (MIT / MIT-Apache).
