# Note di implementazione

Queste note spiegano come BeGrape realizza la specifica dei requisiti e i diagrammi UML, dove se ne discosta e perché.
Descrivono il codice al commit `c088c6e` (27/12/2026).

- Per sapere quale test copre un requisito: [`tracciabilita.md`](tracciabilita.md).
- Per i nomi italiani e inglesi: [`glossario.md`](glossario.md).
- Per le misure complete: [`requisiti-non-funzionali.md`](requisiti-non-funzionali.md) e [`gas/misure.md`](gas/misure.md).

La demo (#45) non è ancora integrata: qui non è descritta e non è usata come prova.

## 1. Contratto, specifica, UML e implementazione

Il contratto è `begrape-ledger/src/BeGrapeLedger.sol`. La libreria Java si adatta al contratto, non il contrario.

| Tema | Requisiti | Nei diagrammi UML | Nell'implementazione |
|---|---|---|---|
| Registrazione singola | rf-06_01, rf-06_02 | solo `registerBatch` | anche `register`, che rifiuta un purl già presente con `AlreadyRegistered` |
| Registrazione a lotti | rf-06_03, rf-06_07, rf-06_11 | `registerBatch` salta i purl presenti | uguale; se manca una dipendenza l'intero lotto è annullato |
| Dati del componente | rf-06_01, rf-07_01 | attributi di `Componente` | registrante, data, hash e dipendenze in storage; purl, licenza e riferimento solo nell'evento `ComponentRegistered` |
| Riferimento alla SBOM | rf-06_06 | `RiferimentoSbom` | `sbomRef`, aggiunto con la #13 (sezione 2) |
| Componente assente | rf-07_06 | esito `NON_REGISTRATO` | `isRegistered` dà `false`; `getComponent` termina con `NotRegistered` |
| Dipendenti diretti | rf-07_04 | `getDependents(id)` | `getDependents(id, offset, limit)` a pagine, più `getDependentsCount` |
| Segnalazione | rf-08_01, rf-08_07 | `report(id, v, g)` | `report(purl, vulnId, severity)`; l'id della vulnerabilità è testo ASCII in un `bytes32` |
| Stato vulnerabile o colpito | rf-08_02, rf-08_03, rf-08_09 | salvato nel registro | ricavato in lettura da `QueryService` (sezione 6) |
| Evento di alert | rf-08_04, rf-09_02 | `Alert(colpito, origine, idVulnerabilita, gravita)` | `Alert(componentId, vulnId)`; gli altri dati sono in altri eventi (sezione 6) |
| Ritiro | rf-08_10 | `withdraw` | uguale; la voce resta con data e segno del ritiro, finché la stessa vulnerabilità non è segnalata di nuovo (sezione 7) |
| Ruoli | rf-12_01, rf-12_02, rf-13_01–rf-13_05 | gestione propria | `AccessControl` di OpenZeppelin; chi distribuisce il contratto è amministratore |
| Storico delle scritture | rf-12_03 | `operazioni(oggetto)` | non realizzato nella libreria: account e momento si leggono da storage, eventi e blocchi. Per i ruoli: chi esegue è in `RoleGranted` e `RoleRevoked`, il momento è quello del blocco |
| Contratto non aggiornabile | rf-11_03, rnf-33 | — | nessun proxy, `delegatecall` o `selfdestruct` e nessuna funzione che cambi l'hash |

Il contratto ha due controlli in più rispetto alla specifica: `SelfDependency` e `DuplicateDependency` rifiutano un
componente che dipende da sé stesso o che elenca due volte la stessa dipendenza.

## 2. Modifiche al contratto

**Compilazione (#12).** Le modifiche sono due:

- `pragma` da `^0.9.0` a `^0.8.28`. OpenZeppelin 5 richiede `^0.8.20`, quindi con 0.9 il contratto non compilava;
  `tload` e `tstore` richiedono almeno solc 0.8.24 e la EVM `cancun`.
- `uint40(block.timestamp)` sostituito in quattro punti da `SafeCast.toUint40(...)`: una data fuori intervallo annulla la
  transazione invece di essere troncata.

La seconda modifica va oltre il criterio della #12 «differenze: solo pragma», che quindi non è rispettato alla lettera.

**Riferimento alla SBOM (#13).** rf-06_06 chiede hash e riferimento della SBOM del progetto, ma il contratto salvava solo
l'hash. `sbomRef` è ora:

- un campo di `ComponentRegistration`;
- un parametro di `register`;
- un campo dell'evento `ComponentRegistered`.

Non è in storage, come purl e licenza: costa meno gas e nei log resta immutabile. Con una variabile in più solc dava
«stack too deep», perciò il ciclo sulle dipendenze è racchiuso in un blocco `{ }`; la logica non cambia. Lo verifica
`test_rf_06_06_sbomRefInEvent`.

## 3. Dipendenze del contratto

Sono copiate in `begrape-ledger/lib`, non sono sottomoduli Git: un clone contiene già tutti i sorgenti.

| Libreria | Versione | Uso |
|---|---|---|
| OpenZeppelin Contracts | 5.7.0 (la più recente nelle intestazioni dei file) | `AccessControl` e `SafeCast`; è copiata l'intera cartella `contracts` |
| forge-std | 1.18.0 (`package.json`) | solo test e script |

La #12 indicava forge-std 1.11.0: vale la versione presente nel repository.

## 4. Punti aperti dell'UML risolti

| Domanda | Risposta |
|---|---|
| Che cosa succede se il purl è già registrato? | `register` lo rifiuta; `registerBatch`, usato dal plugin, lo salta. |
| Come trova i componenti la riscansione? | `RescanService` li elenca dai log `ComponentRegistered`, li passa a Grype in un'unica SBOM e segnala le vulnerabilità non ancora attive. |
| Che effetto ha un ritiro? | La segnalazione resta visibile come ritirata ma non conta per stato, gravità e soglia. Si può segnalare di nuovo. |
| Un errore di registrazione o segnalazione ferma la build? | No, diventa un avviso. Fa eccezione l'archivio irraggiungibile mentre si registra il progetto, se `failIfRegistryUnreachable` è `true`. |
| Che cosa succede con le gravità negligible e unknown? | Compaiono nel report, non superano mai la soglia e non vengono segnalate. |
| Quale thread consegna gli alert al demone? | Quello con cui web3j interroga il nodo ogni 500 ms. Gli alert sono gestiti uno alla volta. |
| Che cosa succede se IPFS non risponde durante la verifica di integrità? | L'esito è «non verificabile», non «non conforme». |

## 5. Scelte intenzionali

**Identificativi delle vulnerabilità (#66, #23)**

- Si usa l'id CVE quando esiste, altrimenti quello GHSA: Grype è eseguito con `--by-cve`. La scelta si basa su un
  confronto tra NVD e GitHub Advisory riportato nella #66: le query sul database locale di Grype sono state fatte il
  22/12/2026 con un LLM e non sono state ripetute per queste note.
- `ReportingService.normalizeId` porta le CVE in maiuscolo e le GHSA al formato `GHSA-` più minuscole. Le altre famiglie
  restano come sono, quindi per loro maiuscole e minuscole distinguono due id.
- Sono rifiutati gli id vuoti, più lunghi di 32 caratteri, non ASCII, con spazi interni o caratteri di controllo.

**Registrazione**

- I lotti hanno al massimo 50 componenti e 15 milioni di gas stimati (53.000 + 91.000 per dipendenza). Se
  `eth_estimateGas` supera la soglia, il client divide il lotto a metà.
- Il limite di gas della transazione è la stima per 1,2.
- SNAPSHOT e purl non validi sono scartati con un avviso, insieme agli archi che li raggiungono.
- Le licenze multiple di una SBOM sono unite con `; ` (#18, #19), perché il modello prevede una sola stringa per componente.

**Alert e demone**

- Una sottoscrizione senza purl è rifiutata da `ReportingService`: riceverebbe tutti gli alert (#23).
- Il webhook ha un tempo di attesa proprio, `webhook.timeoutSeconds`, invece di un thread separato. Un thread avrebbe
  richiesto una coda, persa alla chiusura del demone (#33).

**Plugin**

- Il grafo delle dipendenze viene da Maven Resolver in modalità verbose: contiene anche gli archi verso le dipendenze
  condivise, collegati alla versione scelta da Maven. Sono inclusi gli scope compile e runtime.
- Grype ha almeno 120 s per la scansione, anche con un `begrape.timeoutSeconds` più basso.

## 6. Scelte imposte dalla EVM (C5)

1. **La propagazione avviene nella transazione della segnalazione.** Un contratto non può reagire agli eventi di un altro,
   quindi `report` visita subito tutti i dipendenti.
2. **Gli archi sono salvati nei due versi.** Senza `dependents` il contratto dovrebbe scorrere tutto il registro per
   trovare i dipendenti. Il costo è una scrittura in più per arco.
3. **Lo stato «colpito» non è salvato.** Costerebbe una scrittura per ogni dipendente. `QueryService` lo ricava dalle
   dipendenze, e così vale anche per chi si registra dopo la segnalazione.
4. **I nodi già visitati sono in transient storage.** Ogni segnalazione usa una chiave nuova; ogni componente riceve un
   solo alert anche se è raggiungibile per più percorsi.
5. **`Alert` contiene solo due id.** Origine e gravità sono in `VulnerabilityReported`, nella stessa transazione; il purl
   colpito è in `ComponentRegistered`. `Web3jRegistryClient` li riunisce prima di consegnare l'alert.
6. **I testi stanno solo negli eventi.** Purl, licenza e `sbomRef` costano meno, ma per leggerli servono i log.
7. **Il contratto non è aggiornabile.** Una correzione richiede un nuovo deploy e un nuovo indirizzo nella configurazione.

## 7. Limitazioni effettive

Riguardano il codice attuale. Tra parentesi c'è la issue da cui viene l'osservazione, quando esiste. I casi segnati con
**[provato]** sono stati riprodotti il 27/12/2026 in una copia isolata, con un nodo Anvil reale e, per le cadute, un proxy
che chiude o blocca le connessioni. Gli altri sono ricavati dal codice o dalle issue indicate.

**Vulnerabilità**

- Una stessa vulnerabilità può comparire con due id, uno GHSA e uno CVE: il sistema non confronta gli alias (#66). Può
  succedere se Grype non conosce la CVE, se la CVE arriva dopo la segnalazione o se si segnala a mano una GHSA.
- Il controllo dei duplicati della libreria non è atomico (#23): due account possono superarlo insieme. Il contratto
  accetta comunque solo la prima segnalazione.
- Se una segnalazione ritirata viene ripetuta, contratto e libreria mostrano solo quella nuova: del ritiro precedente resta
  l'evento `VulnerabilityWithdrawn`, che la libreria non legge **[provato]**.
- L'evento `Alert` non contiene purl d'origine e gravità e indica il componente colpito con l'hash del purl **[provato]**:
  rf-08_04 non è rispettato alla lettera. Chi usa la libreria riceve tutti e quattro i dati (rf-09_02); chi legge i log
  direttamente deve unirli da tre eventi.
- Il contratto non normalizza purl e id e accetta anche negligible e unknown: queste regole valgono solo per chi passa
  dalla libreria.

**Licenze**

Sono due limiti diversi: il primo riguarda la lettura e la scrittura di una SBOM, il secondo la sua generazione.

- `SbomReader` e `SbomWriter` conservano tutte le licenze, ma l'unione con `; ` perde la differenza tra id SPDX, nome ed
  espressione, ed è ambigua se un nome contiene `; ` (#18, #19).
- Il plugin prende dai POM solo la prima licenza (`VerifyMojo.licenseName`): le altre non arrivano né nella SBOM né nel
  registro, anche se lettore e scrittore le gestirebbero.

**Build**

- Senza registro e senza Grype, con `failIfRegistryUnreachable=false`, la build passa senza alcun controllo (#36). Il log
  ha due avvisi e l'elenco dei componenti non analizzati, ma il riepilogo dice «nessuna vulnerabilità». Deriva da rf-02_03
  e rf-04_04.
- `failIfRegistryUnreachable` vale solo per il controllo iniziale del registro (rf-04_04) **[provato]**:
  - se il registro cade mentre si leggono gli stati, la build fallisce anche con `false`;
  - se cade dopo le letture, durante registrazione e segnalazioni, la build prosegue con avvisi anche con `true`.
- I 30 s di rnf-06 valgono per ogni attesa di rete, non per l'intera verifica **[provato]**. Con un nodo che non risponde
  il controllo iniziale si ferma dopo 30 s. Dopo una caduta, però, ogni segnalazione attende di nuovo, e una risposta che
  arriva a piccoli pezzi supera il limite: con 2 s impostati, `isAvailable` ha risposto dopo circa 11 s. Per l'archivio
  IPFS il limite copre l'intera risposta.
- Il registro descrive le dipendenze come erano alla prima registrazione. Se un progetto usa una versione corretta di una
  libreria transitiva, può comunque risultare colpito attraverso un componente registrato con la versione vulnerabile.
- Se il database di Grype non è aggiornato e la rete è lenta, la prima scansione può superare il tempo massimo (#29).

**Demone**

- Un webhook che non risponde blocca gli alert successivi per circa 18 s ciascuno: tre tentativi da 5 s più le pause di
  1 s e 2 s. I ritardi si sommano (#33).
- Se all'indirizzo configurato non c'è il contratto, il demone parte ma non riceve nulla (#33).

**Dati**

- Con un archivio `file:` il riferimento scritto sulla blockchain è un percorso assoluto, che può contenere il nome
  dell'utente del computer **[provato]**. In questa configurazione rnf-28 non è rispettato e il dato non si può cancellare.
  Con IPFS, il predefinito, il riferimento è un CID.
- La libreria legge i log dal blocco 0. Su Anvil è veloce, su una catena lunga servirebbe un indice.

**Messaggi e test**

- Il messaggio di `InvalidIdentifierException` non cita spazi interni e caratteri di controllo tra le cause (#18, #23).
- Il registro in memoria dei test controlla il ritiro in un ordine diverso dal contratto (#20). Se un altro segnalatore
  ritira una segnalazione già ritirata, il contratto risponde `NotOriginalReporter`, il registro in memoria «non attiva».
- `Web3jRegistryClient.subscribe` non rifiuta un insieme vuoto di purl; il controllo c'è solo in `ReportingService` (#28).
- La CI non esegue il profilo `it`, il test sulle prestazioni e quello sul gas (#17). L'immagine non contiene il database di
  Grype, quindi il test con Grype reale viene saltato.
- Senza Anvil i test sulla blockchain vengono saltati e non falliscono. La soglia di JaCoCo non dimostra che tutti i test
  siano stati eseguiti (#17).
- La cache della CI riguarda solo i layer Docker: dipendenze Maven e compilatore Solidity si scaricano ogni volta (#17).

## 8. Problemi già risolti

| Problema | Soluzione |
|---|---|
| Il contratto non compilava | `pragma` corretto con la #12 |
| Mancava il riferimento alla SBOM | `sbomRef`, #13 |
| `SbomReader` conservava solo la prima licenza | ora le conserva tutte, #19 |
| Un webhook bloccato fermava il demone per circa 93 s ad alert | attesa separata di 5 s: circa 18 s, #33 |
| Non si poteva controllare che i servizi dipendessero solo dalle interfacce (#18) | i servizi ora esistono e non importano `registry`, `archive` o `scanner` |
| `RealGrypeScannerTest` poteva superare i 180 s mentre Grype scaricava il database | si evita eseguendo prima `docker/run.sh grype-db`, #29; senza questo passo può ripetersi |

## 9. Fuori perimetro

- Unire le segnalazioni CVE e GHSA della stessa vulnerabilità (#66).
- Riprendere una propagazione interrotta (rf-08_06, Should). `firstDependentSince` nel contratto servirebbe a questo, ma la
  libreria non lo usa.
- Recuperare gli alert emessi mentre il demone era spento (rf-09_04, Should): il demone parte dall'ultimo blocco.
- Aggiornare il riferimento di una SBOM già registrata (rf-11_04, Could).
- Eseguire i test di integrazione nella CI.

## 10. Non ancora verificabile

- **Demo completa.** La #45 è in una PR aperta: gli scenari che dipendono dalla demo si verificano dopo il merge.
- **Duplicati per alias.** I tre casi della #66 derivano dal funzionamento di Grype: nel repository non c'è un test che li
  riproduca.
- **Segnalazioni contemporanee.** Il caso dei due account che segnalano insieme è ricavato dal codice, non riprodotto.

## 11. Nomi e modelli da allineare nell'UML

I nomi italiani tradotti sono nel glossario. Qui ci sono solo le differenze che la traduzione non spiega.

| Diagrammi UML | Implementazione |
|---|---|
| `SbomRegistry` | `BeGrapeLedger` |
| `ServizioAlert` | `ReportingService` |
| `ServizioVerifica.verificaIntegrita` restituisce `EsitoVerifica` | `IntegrityService.verify` restituisce `IntegrityResult`, con esito, motivo, hash e data |
| `ServizioRiscansione.riscansiona` restituisce un elenco | `RescanService.run` restituisce un riepilogo numerico |
| `RegistroException` con quattro sottoclassi | `BeGrapeException` con quattordici sottoclassi nel package `errors` |
| `ReportVerifica`, `VoceReport` | `VerificationFlow.Outcome`, `ReportLine` |
| `Valutazione` | `SecurityStatus` |
| `Componente.stato` salvato nel registro | stato calcolato da `QueryService` |
| `Operazione` e `operazioni(oggetto)` | assenti |
| `Gravita` con quattro valori | `Severity` con sei: anche `UNKNOWN` e `NEGLIGIBLE` |
| `Ruolo.AMMINISTRATORE` | assente da `Role`: è `DEFAULT_ADMIN_ROLE` del contratto |
| `ClientRegistro.stimaGas` | interno a `Web3jRegistryClient` |
| `Alert` con quattro campi nel contratto | due campi nel contratto, completi solo nella classe Java |
| SD1: prima Grype, poi il registro | prima il registro, poi Grype |
| SD1: `MojoFailureException` per un parametro errato | `MojoExecutionException` |
| SD2: limite di gas pari alla stima + 15 % | stima + 20 % |
| SD4: `eth_subscribe` | interrogazione periodica dei log ogni 500 ms |
| — | `BeGrape`, punto di accesso alla libreria, e `BeGrapeCli`, con i comandi `status`, `verify`, `report` e `withdraw` |

## 12. Configurazione e credenziali

Nel plugin il parametro Maven prevale sulla variabile d'ambiente, che prevale sul valore predefinito.

| Parametro | Variabile d'ambiente | Predefinito |
|---|---|---|
| `begrape.threshold` | — | `high` |
| `begrape.nodeUrl` | `BEGRAPE_NODE_URL` | `http://127.0.0.1:8545` |
| `begrape.registryAddress` | `BEGRAPE_REGISTRY_ADDRESS` | `0x5FbDB2315678afecb367f032d93F642f64180aa3` |
| `begrape.failIfRegistryUnreachable` | — | `true` |
| `begrape.grypePath` | `BEGRAPE_GRYPE_PATH` | `grype` |
| `begrape.ipfsUrl` | `BEGRAPE_IPFS_URL` | `http://127.0.0.1:5001` |
| `begrape.timeoutSeconds` | — | `30` |
| `begrape.registrantKeyFile` | `BEGRAPE_REGISTRANT_KEY` (la chiave) | nessuna: sola lettura |
| `begrape.reporterKeyFile` | `BEGRAPE_REPORTER_KEY` (la chiave) | nessuna: nessuna segnalazione |

L'indirizzo predefinito è quello del primo contratto distribuito dall'account 0 su un Anvil appena avviato.

- **Chiavi nel plugin**: il file deve stare fuori dal progetto. Una chiave scritta al posto del percorso è rifiutata e gli
  errori non ne mostrano il valore.
- **CLI**: legge la chiave solo da `BEGRAPE_REPORTER_KEY`.
- **Demone**: non usa chiavi e non parte se ne trova una in `daemon.properties`. Il file prevale sulle variabili d'ambiente.
- **Rete**: client e script accettano solo il chainId 31337.
- **Test**: le chiavi derivano dal mnemonico pubblico di Anvil. Dopo il deploy `docker/run.sh` cancella `broadcast/`.

## 13. Versioni

| Immagine Docker | Uso |
|---|---|
| `maven:3.9.16-eclipse-temurin-21-noble` | base di `begrape-dev` |
| `ghcr.io/foundry-rs/foundry:v1.10.1` | forge, cast e Anvil |
| `anchore/grype:v0.122.1` | Grype |
| `eclipse-temurin:21.0.13.1_2-jre-noble` | esecuzione del demone |
| `ipfs/kubo:v0.43.2` | IPFS |

| Strumento o libreria | Versione |
|---|---|
| solc | 0.8.28, EVM `cancun`, ottimizzatore spento |
| web3j | 6.2.0 |
| cyclonedx-core-java | 13.5.0, SBOM in formato 1.7 |
| packageurl-java | 1.5.0 |
| JUnit, AssertJ | 6.1.3, 3.27.7 |
| JaCoCo | 0.8.16 |

La versione minima dichiarata di Grype è la 0.115.0. È stata provata a mano il 27/12/2026 con il binario ufficiale:
`RealGrypeScannerTest` e `PerformanceIT` passano. Le misure della sezione 14 usano la 0.122.1 e la 0.124.0; la CI non esegue
prove con Grype reale.

Il profilo `it` usa Groovy 6.0.1 per gli script di maven-invoker, così funziona anche con JDK successivi al 21.

## 14. Misure

I valori vengono dai documenti della #42 e della #43: per queste note le misure non sono state ripetute.

### Prestazioni, copertura e chiavi (#42)

Misure del 27/12/2026 su WSL2 con Ubuntu 24.04. In locale: JDK 21.0.13, Maven 3.10.3, Anvil 1.11.0 e Grype 0.124.0. In
Docker: le versioni della sezione 13.

| Misura | Risultato | Limite |
|---|---|---|
| Tempo aggiunto con 100 componenti (rnf-01), locale | 3,1 s | 30 s |
| Tempo aggiunto con 100 componenti (rnf-01), Docker | 3,4 s | 30 s |
| Righe coperte, `begrape-core` (rnf-19) | 94,4 % | 80 % |
| Righe coperte, `begrape-maven-plugin` (rnf-19) | 96,1 % | 80 % |
| Righe coperte, `begrape-daemon` (rnf-19) | 88,6 % | 80 % |
| Righe coperte, contratto (rnf-19) | 100 % | 80 % |

- **Prestazioni.** `PerformanceIT` usa Anvil e Grype reali, con i componenti già registrati e il database aggiornato. Misura
  scrittura e rilettura della SBOM, registro, scansione, report e decisione. Non misura la risoluzione delle dipendenze e
  la lettura delle licenze dai POM: il tempo reale è quindi più alto.
- **Copertura.** Non conta i test del profilo `it`. È escluso solo il wrapper generato da web3j.
- **Chiavi (rnf-10).** La ricerca di sequenze da 64 cifre esadecimali nei file e nella storia di Git non ha trovato
  credenziali reali: ci sono solo due hash SHA-256, attesi da `SbomTest` e `InMemoryRegistryClientTest`. La ricerca esclude
  il wrapper generato e le librerie copiate; tra queste, `forge-std` contiene la chiave dell'account 0 di Anvil, pubblica e
  solo di prova. È pubblico anche il mnemonico di Anvil in `AnvilNode` e `docker/run.sh`.

La #42 collega tutti i 23 requisiti non funzionali Must al loro controllo; la stessa corrispondenza è nella matrice.

### Gas (#43)

Valori misurati da `GasBenchmark.t.sol` e registrati il 26/12/2026: grafi con seme fisso, ottimizzatore spento, ogni
scrittura come transazione isolata, costo intrinseco incluso.

| Grafo | Archi | Lotto unico | Lotti da 50 (transazioni) | Chiusura (letture) | Propagazione |
|---|---:|---:|---:|---:|---:|
| catena 10 | 9 | 1.153.146 | 1.153.146 (1) | 55.144 (10) | 193.635 |
| catena 50 | 49 | 6.026.174 | 6.026.174 (1) | 285.664 (50) | 483.457 |
| catena 100 | 99 | 12.117.504 | 12.144.167 (2) | 573.814 (100) | 845.814 |
| catena 200 | 199 | 24.301.916 | 24.381.209 (4) | 1.150.114 (200) | 1.570.792 |
| dag 10 | 22 | 1.740.775 | 1.740.775 (1) | 75.968 (9) | 231.505 |
| dag 50 | 126 | 9.395.404 | 9.395.404 (1) | 301.851 (31) | 707.960 |
| dag 100 | 265 | 19.373.199 | 19.652.538 (2) | 247.378 (27) | 1.330.358 |
| dag 200 | 543 | 39.353.577 | 40.552.231 (4) | 241.615 (26) | 2.577.192 |

- **Registrazione.** Cresce con componenti e archi. Il dag da 200 in un lotto unico supera i 30 milioni di un blocco.
  Dividerlo in lotti da 50 costa il 3 % in più.
- **Chiusura delle dipendenze.** È una lettura, quindi gratuita per chi la fa. Nel dag costa meno a 200 componenti che a 50
  perché quella cima raggiunge meno nodi.
- **Propagazione.** Genera un alert per componente e con 200 componenti resta sotto i 3 milioni.

Le **stime** servono alla libreria per formare i lotti e non sono misure. Qui sono più alte del valore misurato:

| Grafo | Stima | Misura |
|---|---:|---:|
| catena 200 | 28,7 milioni | 24,3 milioni |
| dag 200 | 60 milioni | 39,4 milioni |

**Confronto con le misure precedenti del gruppo**, per un progetto con 100 dipendenze dirette (101 componenti):

| | Gruppo | Misura attuale |
|---|---:|---:|
| 101 transazioni singole | 8.956.275 | 12.822.183 |
| Lotto unico | 6.324.240 | 10.158.295 |
| Rapporto tra lotto e singole | 0,71 | 0,79 |

La misura attuale è più alta di circa 3,8–3,9 milioni. Il documento della #43 lo spiega soprattutto con gli archi inversi
`dependents`, che qui richiedono due scritture nuove per arco. Contano meno `license` e `sbomRef` nell'evento e i purl più
lunghi. La spiegazione viene dal codice: il peso di ogni causa non è stato misurato.
