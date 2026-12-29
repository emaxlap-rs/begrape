# Note di implementazione

Queste note spiegano come BeGrape realizza la specifica dei requisiti e i diagrammi UML, dove se ne discosta e perché.
Descrivono il codice al commit `a8934e3` (29/12/2026).

- Per sapere quale test copre un requisito: [`tracciabilita.md`](tracciabilita.md).
- Per i nomi italiani e inglesi: [`glossario.md`](glossario.md).
- Per le misure complete: [`requisiti-non-funzionali.md`](requisiti-non-funzionali.md) e [`gas/misure.md`](gas/misure.md).

## 1. Contratto, specifica, UML e implementazione

Il contratto è `begrape-ledger/src/BeGrapeLedger.sol`. La libreria Java si adatta al contratto, non il contrario.

| Tema | Requisiti | Nei diagrammi UML | Nell'implementazione |
|---|---|---|---|
| Registrazione singola | rf-06_01, rf-06_02 | solo `registerBatch` | anche `register`, che rifiuta un purl già presente con `AlreadyRegistered` |
| Registrazione a lotti | rf-06_03, rf-06_07, rf-06_11 | `registerBatch` salta i purl presenti | uguale; se manca una dipendenza l'intero lotto è annullato |
| Dati del componente | rf-06_01, rf-07_01 | attributi di `Componente` | registrante, data, hash, purl e dipendenze in storage; licenza e riferimento solo nell'evento `ComponentRegistered`. La libreria legge anche il purl dall'evento |
| Riferimento alla SBOM | rf-06_06 | `RiferimentoSbom` | `sbomRef`, aggiunto con la #13 (sezione 2) |
| Componente assente | rf-07_06 | esito `NON_REGISTRATO` | `isRegistered` dà `false`; `getComponent` termina con `NotRegistered` |
| Dipendenti diretti | rf-07_04 | `getDependents(id)` | `getDependents(id, offset, limit)` a pagine, più `getDependentsCount` |
| Segnalazione | rf-08_01, rf-08_07 | `report(id, v, g)` | `report(purl, vulnId, severity)`; l'id della vulnerabilità è testo ASCII in un `bytes32` |
| Stato vulnerabile o colpito | rf-08_02, rf-08_03, rf-08_09 | salvato nel registro | ricavato in lettura da `QueryService` (sezione 6) |
| Evento di alert | rf-08_04, rf-09_02 | `Alert(colpito, origine, idVulnerabilita, gravita)` | `Alert(componentId, vulnId, componentPurl, originPurl, severity)`: i quattro dati richiesti, più l'hash del purl colpito per filtrare gli eventi |
| Ritiro | rf-08_10 | `withdraw` | uguale; la voce ritirata resta consultabile, anche se la stessa vulnerabilità viene segnalata di nuovo |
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

Non è in storage, come la licenza: costa meno gas e nei log resta immutabile. Con una variabile in più solc dava
«stack too deep», perciò il ciclo sulle dipendenze è racchiuso in un blocco `{ }`; la logica non cambia. Lo verifica
`test_rf_06_06_sbomRefInEvent`.

**Evento `Alert` e storico dei ritiri (#98).** Due requisiti non erano rispettati alla lettera:

- rf-08_04 chiede quattro dati nell'evento, ma `Alert` conteneva solo due id. Ora contiene anche i purl del componente
  colpito e di quello d'origine e la gravità. Per questo il purl è salvato in storage: durante la propagazione il contratto
  deve poterlo leggere. Il costo è di circa 67.000 gas in più per ogni componente registrato (sezione 14).
- rf-08_10 chiede una traccia consultabile del ritiro, ma una nuova segnalazione sovrascriveva quella ritirata. Ora `report`
  aggiunge sempre una voce.

Li verificano `test_rf_08_04_alertCarriesPurlsIdAndSeverity` e `test_rf_08_10_withdrawAndReportAgain`.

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
| Come trova i componenti la riscansione? | `RescanService` li elenca dai log `ComponentRegistered`, li passa a Grype in un'unica SBOM e segnala le vulnerabilità mai segnalate prima. |
| Che effetto ha un ritiro? | La segnalazione resta visibile come ritirata ma non conta per stato, gravità e soglia. Plugin e riscansione non la ripetono; a mano si può segnalare di nuovo. |
| Un errore di registrazione o segnalazione ferma la build? | No, diventa un avviso. Fanno eccezione il registro che non risponde e l'archivio irraggiungibile mentre si registra il progetto, se `failIfRegistryUnreachable` è `true`. |
| Che cosa succede con le gravità negligible e unknown? | Compaiono nel report, non superano mai la soglia e non vengono segnalate. |
| Quale thread consegna gli alert al demone? | Quello con cui `Web3jRegistryClient` interroga il nodo ogni 500 ms. Gli alert sono gestiti uno alla volta. |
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

- I lotti hanno al massimo 50 componenti e 15 milioni di gas stimati (145.000 + 91.000 per dipendenza). Se
  `eth_estimateGas` supera la soglia, il client divide il lotto a metà.
- Il limite di gas della transazione è la stima per 1,2.
- SNAPSHOT e purl non validi sono scartati con un avviso, insieme agli archi che li raggiungono.
- Le licenze multiple di una SBOM sono unite con `; ` (#18, #19), perché il modello prevede una sola stringa per componente.

**Alert e demone**

- Una sottoscrizione senza purl è rifiutata, sia da `ReportingService` sia da `Web3jRegistryClient`: riceverebbe tutti gli
  alert (#23).
- `Web3jRegistryClient` legge gli alert dal primo blocco non ancora letto e avanza solo se la lettura riesce. Così gli alert
  emessi mentre il nodo non risponde arrivano quando torna (#100, #111). I filtri di web3j non bastavano: il nodo li
  dimentica quando si riavvia.
- Se la blockchain riparte da zero, per esempio dopo `docker/run.sh reset`, il demone se ne accorge dall'hash dell'ultimo
  blocco letto e ricomincia dal primo.
- Il webhook ha un tempo di attesa proprio, `webhook.timeoutSeconds`, invece di un thread separato. Un thread avrebbe
  richiesto una coda, persa alla chiusura del demone (#33).

**Archivio**

- Con un archivio `file:` il riferimento è `file:<sha256>.json`, senza cartelle: finisce sulla blockchain e un percorso
  potrebbe contenere il nome dell'utente (#97). La cartella si indica di nuovo a chi legge. `RegistrationService` rifiuta i
  percorsi locali anche se l'archivio non è della libreria.

**Plugin**

- `failIfRegistryUnreachable` vale per tutta la verifica (#96). Con `true` la build si ferma alla prima caduta del registro;
  con `false` scrive un solo avviso, scarta gli stati letti a metà e non lo contatta più.
- Il grafo delle dipendenze viene da Maven Resolver in modalità verbose: contiene anche gli archi verso le dipendenze
  condivise, collegati alla versione scelta da Maven. Sono inclusi gli scope compile e runtime.
- Grype ha almeno 120 s per la scansione, anche con un `begrape.timeoutSeconds` più basso.
- Una vulnerabilità ritirata non viene segnalata di nuovo in automatico (#107): Grype la troverebbe a ogni build e
  annullerebbe la decisione di chi l'ha ritirata.

**Installazione e account (#113)**

- `install.sh` e `uninstall.sh` installano e rimuovono i pacchetti scelti. I servizi in Docker conservano catena e SBOM tra un
  avvio e l'altro; `docker/run.sh reset` li elimina.
- `docker/create-account.sh` crea un account con fondi di prova e ruolo e salva la chiave in `~/.config/begrape`. Il nome del
  file conserva fuori dalla catena a chi appartiene l'indirizzo: è l'associazione chiesta da rf-12_04 (Should). Nulla
  impedisce però di usare lo stesso account in più persone.

## 6. Scelte imposte dalla EVM (C5)

1. **La propagazione avviene nella transazione della segnalazione.** Un contratto non può reagire agli eventi di un altro,
   quindi `report` visita subito tutti i dipendenti.
2. **Gli archi sono salvati nei due versi.** Senza `dependents` il contratto dovrebbe scorrere tutto il registro per
   trovare i dipendenti. Costa una scrittura in storage in più per arco, due per il primo dipendente.
3. **Lo stato «colpito» non è salvato.** Costerebbe una scrittura per ogni dipendente. `QueryService` lo ricava dalle
   dipendenze, e così vale anche per chi si registra dopo la segnalazione.
4. **I nodi già visitati sono in transient storage.** Ogni segnalazione usa una chiave nuova; ogni componente riceve un
   solo alert anche se è raggiungibile per più percorsi.
5. **Il purl è in storage, licenza e `sbomRef` no.** Un contratto non può leggere gli eventi, nemmeno i propri: per scrivere
   il purl in `Alert` deve averlo in storage. Licenza e `sbomRef` servono solo a chi legge da fuori, quindi stanno
   nell'evento `ComponentRegistered` e costano meno.
6. **La propagazione ha un limite di dimensione.** Deve stare in un blocco: con 30 milioni di gas si arriva a poco meno di
   1.100 componenti colpiti (sezione 7).
7. **Il contratto non è aggiornabile.** Una correzione richiede un nuovo deploy e un nuovo indirizzo nella configurazione.

## 7. Limitazioni effettive

Riguardano il codice attuale. Tra parentesi c'è la issue da cui viene l'osservazione, quando esiste.

**Vulnerabilità**

- Una stessa vulnerabilità può comparire con due id, uno GHSA e uno CVE: il sistema non confronta gli alias (#66). Può
  succedere se Grype non conosce la CVE, se la CVE arriva dopo la segnalazione o se si segnala a mano una GHSA.
- Il controllo dei duplicati della libreria non è atomico (#23): due account possono superarlo insieme. Il contratto
  accetta comunque solo la prima segnalazione.
- Se un componente ha più di circa 1.100 dipendenti transitivi, la segnalazione non sta in una transazione e viene rifiutata
  per intero (#98). Il valore è stimato da una prova con 1.000 componenti. Dividere la propagazione è rf-08_06 (Should), non
  realizzato.
- Una segnalazione ritirata per errore va ripetuta a mano: plugin e riscansione la saltano (#107).
- Il contratto non normalizza purl e id e accetta anche negligible e unknown: queste regole valgono solo per chi passa
  dalla libreria.
- Il registro descrive le dipendenze come erano alla prima registrazione. Se un progetto usa una versione corretta di una
  libreria transitiva, può comunque risultare colpito attraverso un componente registrato con la versione vulnerabile.

**Licenze**

- Le licenze multiple sono conservate tutte, ma l'unione con `; ` perde la differenza tra id SPDX, nome ed espressione, ed è
  ambigua se un nome contiene `; ` (#18, #19).

**Build**

- Con 100 componenti il plugin può superare i 30 s di rnf-01 se la memoria libera è poca e il disco è lento: su un portatile
  a batteria una prova su sei è durata 30,3 s. Quasi tutto il tempo serve a Grype per caricare la base dati (sezione 14).
- Senza registro e senza Grype, con `failIfRegistryUnreachable=false`, la build passa senza alcun controllo (#36). Deriva da
  rf-02_03 e rf-04_04. Il riepilogo lo dice: «nessun controllo eseguito».
- I 30 s di rnf-06 valgono per ogni richiesta, non per l'intera verifica. Un nodo lento che risponde sempre entro il limite
  può quindi allungare la build.
- Se la base dati di Grype non è aggiornata e la rete è lenta, la prima scansione può superare il tempo massimo (#29).

**Demone**

- Un webhook che non risponde blocca gli alert successivi per circa 18 s ciascuno: tre tentativi da 5 s più le pause di
  1 s e 2 s. I ritardi si sommano (#33).
- Se il canale rifiuta un alert dopo i tentativi, il demone lo scrive su stderr ma non lo invia più.
- Gli alert emessi mentre il demone è spento non vengono recuperati (rf-09_04, Should).

**Registro e servizi locali**

- La libreria legge i log dal blocco 0. Su Anvil è veloce, su una catena lunga servirebbe un indice.
- I servizi usano un solo nodo Anvil: il prototipo mostra la logica del registro, non la distribuzione su più nodi. Chiunque
  raggiunga la porta 8545 può agire da amministratore, perché le chiavi degli account di Anvil sono pubbliche.
- Una SBOM in un archivio `file:` si recupera solo indicando la stessa cartella usata per la registrazione.
- Il funzionamento è provato solo su Linux e WSL2 (#66).
- Servizi, demone in Docker e script per gli account richiedono la cartella del clone (#66).

**Test e CI**

- La CI non esegue il profilo `it`, il test sulle prestazioni e quello sul gas (#17). La demo va lanciata a mano.
- L'immagine di sviluppo non contiene la base dati di Grype, quindi nella CI `RealGrypeScannerTest` viene saltato. Grype reale
  è usato solo nella prova dell'installazione, su un progetto senza dipendenze.
- In locale, senza Anvil, i test sulla blockchain vengono saltati e non falliscono, salvo impostare
  `BEGRAPE_REQUIRE_ANVIL=true`. Nella CI e con `docker/run.sh test` la variabile è già impostata (#101).
- Nessun test controlla la data di concessioni e revoche dei ruoli (rf-12_03).

## 8. Problemi già risolti

| Problema | Soluzione |
|---|---|
| Il contratto non compilava | `pragma` corretto con la #12 |
| Mancava il riferimento alla SBOM | `sbomRef`, #13 |
| `SbomReader` conservava solo la prima licenza | ora le conserva tutte, #19 |
| Il plugin prendeva dai POM solo la prima licenza | ora le prende tutte, #102 |
| Un webhook bloccato fermava il demone per circa 93 s ad alert | attesa separata di 5 s: circa 18 s, #33 |
| Non si poteva controllare che i servizi dipendessero solo dalle interfacce (#18) | i servizi ora esistono e non importano `registry`, `archive` o `scanner` |
| `RealGrypeScannerTest` poteva superare i 180 s mentre Grype scaricava la base dati | si evita eseguendo prima `docker/run.sh grype-db`, #29; senza questo passo può ripetersi |
| Una risposta a piccoli pezzi superava i 30 s di rnf-06 | il limite copre l'intera richiesta, #95 |
| `failIfRegistryUnreachable` valeva solo nel controllo iniziale (rf-04_04) | vale per tutta la verifica, #96 |
| Con un archivio `file:` finiva sulla blockchain un percorso locale (rnf-28) | il riferimento contiene solo l'hash, #97 |
| `Alert` non conteneva purl e gravità (rf-08_04) e una nuova segnalazione cancellava il ritiro (rf-08_10) | evento completo e una voce per ogni segnalazione, #98 |
| Il demone perdeva gli alert se il nodo non rispondeva | lettura ripresa dal primo blocco non letto, #100 e #111 |
| Il demone partiva anche se all'indirizzo non c'era un contratto | l'avvio fallisce con un errore, #100 |
| Plugin e riscansione segnalavano di nuovo le vulnerabilità ritirate | le saltano, #107 |
| Il messaggio di `InvalidIdentifierException` non citava tutte le cause e il registro in memoria controllava il ritiro in un ordine diverso dal contratto | allineati, #102 |
| La CI scaricava ogni volta librerie e compilatore e poteva saltare i test su Anvil | cache e Anvil obbligatorio, #101 |

## 9. Fuori perimetro

- Unire le segnalazioni CVE e GHSA della stessa vulnerabilità (#66).
- Riprendere una propagazione interrotta (rf-08_06, Should). `firstDependentSince` nel contratto servirebbe a questo, ma la
  libreria non lo usa.
- Recuperare gli alert emessi mentre il demone era spento (rf-09_04, Should): all'avvio il demone parte dall'ultimo blocco.
- Aggiornare il riferimento di una SBOM già registrata (rf-11_04, Could).
- Eseguire i test di integrazione nella CI.

## 10. Demo e casi non ancora verificati

`demo/demo.sh` (#45), oppure `docker/run.sh demo`, esegue nove passi e si ferma al primo risultato diverso da quello atteso.
Copre tre criteri di accettazione dello stato dell'arte:

| Criterio | Passi | Che cosa mostra |
|---|---|---|
| UN-03 | 2–7 | una segnalazione su `level-d` genera un alert per ognuno dei quattro progetti della catena; la build di `app-a` fallisce e, dopo il ritiro, passa di nuovo |
| UN-05 | 8 | cambiando un byte della SBOM archiviata la verifica passa da «conforme» a «non conforme» |
| UN-02 | 9 | la build di `vulnerable-log4j` fallisce per CVE-2021-44228 |

Restano due casi ricavati dal codice, senza un test che li riproduca:

- **Duplicati per alias**: i tre casi della #66 derivano dal funzionamento di Grype.
- **Segnalazioni contemporanee**: due account che segnalano insieme la stessa vulnerabilità.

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
| `Alert` con quattro campi nel contratto | cinque campi: gli stessi dati più l'hash del purl colpito |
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
- **Account**: `docker/create-account.sh` salva la chiave in un file leggibile solo dall'utente e non la stampa.
- **Rete**: client e script di deploy accettano solo il chainId 31337.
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
`RealGrypeScannerTest` e `PerformanceIT` passano. Il codice era quello del commit `c088c6e`.

Il profilo `it` usa Groovy 6.0.1 per gli script di maven-invoker, così funziona anche con JDK successivi al 21.

## 14. Misure

I valori vengono dai documenti della #42 e della #43, aggiornati con la #98. Il 29/12/2026, sul commit `a8934e3`, sono stati
ripetuti il benchmark del gas, con gli stessi risultati, e la copertura. Le prestazioni
non sono state ripetute.

### Prestazioni, copertura e chiavi (#42)

| Misura | Risultato | Limite |
|---|---|---|
| Tempo aggiunto con 100 componenti (rnf-01), WSL2, locale e Docker | 3,1 s e 3,4 s | 30 s |
| Tempo aggiunto con 100 componenti (rnf-01), portatile Linux a batteria, locale | da 23,6 a 30,3 s, sei prove | 30 s |
| Tempo aggiunto con 100 componenti (rnf-01), portatile Linux a batteria, Docker | da 17,2 a 18,5 s, tre prove | 30 s |
| Righe coperte, `begrape-core` (rnf-19) | 96,1 % | 80 % |
| Righe coperte, `begrape-maven-plugin` (rnf-19) | 96,2 % | 80 % |
| Righe coperte, `begrape-daemon` (rnf-19) | 88,6 % | 80 % |
| Righe coperte, contratto (rnf-19) | 100 % | 80 % |

- **Prestazioni.** `PerformanceIT` usa Anvil e Grype reali, con i componenti già registrati e la base dati aggiornata. Misura
  scrittura e rilettura della SBOM, registro, scansione, report e decisione. Non misura la risoluzione delle dipendenze e
  la lettura delle licenze dai POM: il tempo reale è quindi più alto. Sul portatile una scansione è durata 17,9 s leggendo la
  base dati dal disco e 2,8 s con la base dati in RAM.
- **Copertura.** Non conta i test del profilo `it`. È escluso solo il wrapper generato da web3j. Per i moduli Java JaCoCo fa
  fallire la build sotto la soglia; per il contratto la soglia si controlla a mano.
- **Chiavi (rnf-10).** La ricerca di sequenze da 64 cifre esadecimali nei file e nella storia di Git non ha trovato
  credenziali reali: ci sono solo due hash SHA-256, attesi da `SbomTest` e `InMemoryRegistryClientTest`. La ricerca esclude
  il wrapper generato e le librerie copiate; tra queste, `forge-std` contiene la chiave dell'account 0 di Anvil, pubblica e
  solo di prova. È pubblico anche il mnemonico di Anvil in `AnvilNode`, `docker/run.sh` e `demo/demo.sh`.

### Gas (#43, #98)

Valori misurati da `GasBenchmark.t.sol`: grafi con seme fisso, ottimizzatore spento, ogni scrittura come transazione isolata,
costo intrinseco incluso.

| Grafo | Archi | Lotto unico | Lotti da 50 (transazioni) | Chiusura (letture) | Propagazione |
|---|---:|---:|---:|---:|---:|
| catena 10 | 9 | 1.824.206 | 1.824.206 (1) | 55.144 (10) | 285.542 |
| catena 50 | 49 | 9.381.474 | 9.381.474 (1) | 285.664 (50) | 969.569 |
| catena 100 | 99 | 18.828.104 | 18.854.767 (2) | 573.814 (100) | 1.824.682 |
| catena 200 | 199 | 37.723.116 | 37.802.409 (4) | 1.150.114 (200) | 3.535.171 |
| dag 10 | 22 | 2.411.835 | 2.411.835 (1) | 75.968 (9) | 323.379 |
| dag 50 | 126 | 12.750.704 | 12.750.704 (1) | 301.851 (31) | 1.194.034 |
| dag 100 | 265 | 26.083.799 | 26.363.138 (2) | 247.378 (27) | 2.309.182 |
| dag 200 | 543 | 52.774.777 | 53.973.431 (4) | 241.615 (26) | 4.541.612 |

- **Registrazione.** Cresce con componenti e archi. Con 200 componenti un lotto unico supera i 30 milioni di un blocco, sia
  nella catena sia nel dag. Nel dag da 200 dividerlo in lotti da 50 costa circa il 2 % in più.
- **Chiusura delle dipendenze.** È una lettura, quindi gratuita per chi la fa. Nel dag costa meno a 200 componenti che a 50
  perché quella cima raggiunge meno nodi.
- **Propagazione.** Genera un alert per componente: da 18.000 a 23.000 gas ciascuno con 100 e 200 componenti. Una prova a
  parte sul dag da 1.000 dà 23,0 milioni.

Le **stime** servono alla libreria per formare i lotti e non sono misure. Qui sono più alte del valore misurato:

| Grafo | Stima | Misura |
|---|---:|---:|
| catena 200 | 47,1 milioni | 37,7 milioni |
| dag 200 | 78,4 milioni | 52,8 milioni |

**Confronto con le misure precedenti del gruppo**, per un progetto con 100 dipendenze dirette (101 componenti):

| | Gruppo | Misura attuale |
|---|---:|---:|
| 101 transazioni singole | 8.956.275 | 19.599.889 |
| Lotto unico | 6.324.240 | 16.936.001 |
| Rapporto tra lotto e singole | 0,71 | 0,86 |

La misura attuale è più alta di circa 10,6 milioni. Circa 6,8 vengono dal purl in storage, aggiunto con la #98. Il documento
della #43 spiega il resto soprattutto con gli archi inversi `dependents`, che qui richiedono due scritture nuove per arco.
Contano meno `license` e `sbomRef` nell'evento e i purl più lunghi.
