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

1. **`pragma solidity ^0.9.0` → `^0.8.28`.** Con `^0.9.0` il contratto non compila: OpenZeppelin 5.x (anche l'ultima, 5.7.0) dichiara `pragma ^0.8.20`, incompatibile con 0.9. 0.8.28 è la versione con cui il gruppo ha misurato il gas (note del contratto); `tload`/`tstore` richiedono ≥ 0.8.24 ed EVM `cancun`. `foundry.toml` fissa `solc_version = "0.8.28"`; l'ottimizzatore resta spento (predefinito), come nelle misure del gruppo.
2. **Riferimento alla SBOM (`sbomRef`).** rf-06_06 chiede hash **e riferimento** per il progetto e le note del gruppo dicono «deve memorizzare l'URL alla SBOM»; il contratto memorizzava solo l'hash. Il test `test_rf_06_06_riferimentoSbomNellEvento` non compilava. Aggiunto `string sbomRef` a `ComponentRegistration`, a `register` e all'evento `ComponentRegistered`, **senza** scriverlo in storage, coerentemente con la scelta del gruppo per purl e licenza (meno gas; il dato resta immutabile nei log). Per non superare il limite di stack di solc senza `via-ir` le variabili del ciclo sulle dipendenze sono racchiuse in un blocco `{ }`: nessun cambiamento di logica.

Nessun'altra modifica: tutti gli altri requisiti Must sono coperti dal contratto così com'è (34 test, 100% righe).

## 3. Dipendenze del contratto

OpenZeppelin 5.7.0 (solo `AccessControl` e le sue 4 dipendenze) e forge-std v1.11.0 sono **copiati** in `src/smart-contract/lib/` invece di essere sottomoduli git: un clone pulito compila senza `git submodule update` e senza rete (MIT / MIT-Apache).

## 4. Punti aperti dei diagrammi UML: come sono stati risolti

| Punto aperto | Risoluzione |
|---|---|
| Purl già presente | `register` (singolo) fa revert `AlreadyRegistered` → `ComponenteGiaRegistratoException` (rf-06_02, rf-05_03). `registerBatch`, usato dal flusso della SBOM, salta i già presenti e li riusa (rf-06_07, rf-06_11). |
| Riscansione (rf-14_01) | Il contratto non ha `componentCount`/`componentIdAt`: `ClientRegistroWeb3j.numeroComponenti`/`purlAllIndice` leggono i log `ComponentRegistered` del registro dal blocco 0 (poi solo i blocchi nuovi, in modo incrementale). `ServizioRiscansione` costruisce una SBOM CycloneDX sintetica con quei purl, la passa a Grype e segnala le vulnerabilità ≥ low non già attive. Goal `begrape:riscansiona` senza progetto, adatto a cron/CI. |
| Effetto del ritiro | La voce resta in `getVulnerabilities` con `withdrawn` e data (rf-10_01), compare nel report come «(ritirata)», non conta per la gravità efficace né per la soglia (rf-03_03). La storia completa sta negli eventi `VulnerabilityReported`/`VulnerabilityWithdrawn`. Una ri-segnalazione riattiva la voce. |
| Eccezioni di registra/segnala nel flusso del plugin | Avvisi nel log, non interrompono la build (§7.3 passi 8–9); la decisione della build dipende solo da soglia e registro. Unica eccezione: archivio non raggiungibile durante la registrazione del progetto con `falliSeRegistroIrraggiungibile=true` → build fallita (rnf-06 → rf-04_04). |
| Segnalazione su componente non registrato | Revert `NotRegistered` → `ComponenteNonRegistratoException`. Il plugin registra prima le dipendenze (passo 8) e segnala solo componenti registrati. |
| Timeout IPFS | 30 s (rnf-06) → `ArchivioNonRaggiungibileException`; nella verifica di integrità l'esito è `NON_VERIFICABILE`. |
| Gravità Negligible/Unknown | Solo nel report: non superano mai la soglia e non vengono segnalate. |
| Thread di `suAlert` nel demone | Il thread di polling di web3j (`ethLogFlowable`, intervallo 500 ms) su un executor dedicato del client; il canale è chiamato in modo sequenziale, un alert alla volta. Un errore del canale finisce su stderr e non ferma la sottoscrizione. |
| Purl e licenza non in storage | Ricavati dai log `ComponentRegistered` (indicizzati per `id`) e tenuti in cache per esecuzione; le segnalazioni non sono mai in cache. |

## 5. Limiti noti

- **Falso positivo per versioni risolte diversamente.** Il grafo del registro descrive le dipendenze *come sono state registrate*, non come Maven le risolve nel singolo progetto. Esempio: `D` registrata con `log4j-core 2.14.1`; un progetto dipende da `D` ma per «vince la dichiarazione più vicina» risolve `log4j-core 2.17.1`. Il registro dice che il progetto è colpito attraverso `D` e la build fallisce comunque. Scelta accettata: è il comportamento conservativo e il report mostra il percorso, così chi legge capisce da dove viene.
- **Id delle vulnerabilità ≤ 32 caratteri**: il contratto li tiene in un `bytes32` ASCII. Gli id CVE/GHSA/OSV rientrano; uno più lungo è rifiutato con `IdentificativoNonValidoException` prima di spendere gas.
- **Elenco dei componenti dai log**: la riscansione e la risoluzione `id → purl` leggono i log dal blocco 0. Su Anvil è immediato; su una catena lunga servirebbe un indicizzatore (fuori perimetro).
- **Propagazione in una sola transazione** (rf-08_06 è fuori perimetro): con 200 componenti costa circa 2,6 M gas (`docs/gas/misure.md`), molto sotto il limite di blocco, ma cresce linearmente con i dipendenti transitivi.
- **log4j-core 2.17.1** è la versione «corretta» degli esempi: Grype 0.122.1 con la base dati del 10/12/2026 non vi trova vulnerabilità ≥ high (la build passa, IT `log4j-corretto`). Se la base dati cambiasse, l'IT lo segnalerebbe.

## 6. Scelte imposte dalla EVM (C5)

1. **Niente eventi tra contratti.** Un contratto non può ascoltare eventi: la propagazione non può essere «reattiva». Il registro la fa **dentro la transazione** della segnalazione, visitando gli archi inversi.
2. **Archi inversi in storage.** Ogni registrazione scrive l'arco anche in `dependents` della dipendenza: costa una scrittura in più per arco (circa metà del costo per dipendenza nelle misure), ma è l'unico modo per trovare i dipendenti on-chain senza scorrere tutto il grafo.
3. **Stato «colpito» ricavato in lettura.** Nessuna scrittura per marcare i colpiti: costerebbe una scrittura per dipendente a ogni segnalazione e non coprirebbe i componenti registrati dopo. La libreria ricava lo stato dalla chiusura delle dipendenze, quindi un componente registrato dopo la segnalazione risulta colpito (rf-08_09).
4. **Memoria della visita.** Il gruppo usa una DFS iterativa con l'insieme dei visitati in **transient storage** (`tstore`/`tload`, EIP-1153) con una chiave nuova per ogni segnalazione: costo costante per nodo, nessun array grande quanto tutto il registro, un solo `Alert` per componente anche con più percorsi (rf-08_05). Limite: lo stack della visita cresce con la larghezza del grafo (array in memoria che raddoppia).
5. **`Alert` minimale.** `Alert(componentId, vulnId)` costa poco per nodo; origine e gravità si ricavano dalla `VulnerabilityReported` della stessa transazione (la libreria legge la ricevuta).
6. **Dati testuali solo negli eventi.** Purl, licenza e `sbomRef` non sono in storage: restano immutabili e verificabili nei log a una frazione del costo. Conseguenza: le letture passano da `eth_getLogs`.
7. **Non aggiornabile** (rnf-33): niente proxy né `selfdestruct`; una correzione richiede un nuovo deploy e una nuova configurazione dell'indirizzo.

## 7. Nomi da allineare nei diagrammi UML

| Diagrammi / CLAUDE.md | Implementazione |
|---|---|
| `SbomRegistry` | `BeGrapeLedger` |
| `ComponentNotRegistered` | `NotRegistered` |
| `getComponent` con `exists` | `isRegistered` + `getComponent` (revert se assente) |
| `getDependents(id)` | `getDependents(id, offset, limit)` + `getDependentsCount(id)` |
| `componentCount`, `componentIdAt`, `idOf` | assenti: log `ComponentRegistered`, `keccak256` lato Java |
| `Alert(affected, origin, affectedPurl, originPurl, vulnId, severity)` | `Alert(componentId, vulnId)` |
| `report(componentId, string vulnId, s)` / `withdraw` | `report(string purl, bytes32 vulnId, s)` / `withdraw(string purl, bytes32 vulnId)` |
| `Severity {Low..Critical}` | `{Unknown, Negligible, Low, Medium, High, Critical}` |
| `DependencyCollectorBuilder` (grafo raccolto) | `DependencyGraphBuilder` (grafo **risolto**, con le versioni vincenti di Maven: è quello che finisce nel jar) |
| `ClientRegistro.numeroComponenti/purlAllIndice` | invariati, implementati dai log |
| — | `StrumentoBeGrape` (CLI minima della libreria per demo e script: `stato`, `verifica`, `segnala`, `ritira`) |

## 8. Altre scelte

- **Configurazione**: parametro Maven > variabile d'ambiente > valore predefinito (§7.2). Nel demone il file `demone.properties` prevale sulle variabili `BEGRAPE_URL_NODO`/`BEGRAPE_INDIRIZZO_REGISTRO` (il file è la configurazione esplicita, come il parametro nel plugin).
- **Chiavi**: solo da variabile d'ambiente o da file fuori da `${project.basedir}`; validate come 64 cifre esadecimali senza mai riportarne il valore. Nei test le chiavi si derivano a runtime dal mnemonico pubblico di Anvil (BIP-32): nessuna chiave nei sorgenti. La demo le ottiene con `cast wallet private-key` e le passa solo per variabile d'ambiente; la cartella `broadcast/` di Foundry viene cancellata dopo ogni deploy.
- **Archivio su file system nella demo**: `app-a` archivia la SBOM con `ArchivioFileSystem` (`-Dbegrape.urlIpfs=file://...`) per poterne alterare un byte (UN-05); le altre build usano IPFS.
- **Integration test del plugin**: maven-invoker con script Groovy; il Groovy incluso nell'invoker non legge le classi del JDK 27 della macchina di sviluppo, perciò il profilo `it` forza Groovy 6.0.1. In Docker il JDK è il 21.
- **web3j registra con SLF4J**: nel jar del demone c'è `slf4j-nop`, così l'uscita resta quella del canale configurato.
- **Ottimizzatore spento** (valore predefinito di Foundry, non cambiato), come nelle misure del gruppo.

## 9. Versioni fissate (Docker)

| Immagine | Tag |
|---|---|
| base di sviluppo | `maven:3.9.16-eclipse-temurin-21-noble` |
| Foundry (forge, cast, anvil) | `ghcr.io/foundry-rs/foundry:v1.10.1` (Ubuntu 22.04, glibc 2.35: binari compatibili con la base) |
| Grype | `anchore/grype:v0.122.1` |
| esecuzione del demone | `eclipse-temurin:21.0.13.1_2-jre-noble` |
| IPFS | `ipfs/kubo:v0.43.2` |

In locale: Foundry 1.10.1, Grype 0.122.1, Maven 3.10, JDK 27 (compilazione con `release 21`).

## 10. Misure

- **rnf-01** (`PrestazioniIT`, profilo `-Pit`): verifica di 101 componenti già registrati (DAG di 100 + progetto), Anvil locale, Grype reale con base dati aggiornata: **7,8 s** in locale, **10,3 s** in Docker (limite 30 s). La demo misura anche la build completa di `vulnerabile-log4j`: circa 12 s compresa la risoluzione di Maven.
- **rnf-34**: `docs/gas/misure.md`.
- **rnf-19, copertura delle righe**: contratti e script 100% (`forge coverage`); `begrape-core` 94,1%, `begrape-maven-plugin` 97,1%, `begrape-daemon` 82,1% (JaCoCo, soglia 0,80 per modulo, escluso solo il wrapper generato).
