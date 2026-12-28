# Glossario di traduzione (italiano → inglese)

Riferimento unico per il porting del codice dal branch `claude-dev` (`76420af`) a `dev`, svolto in parallelo da cinque persone. Mantiene i nomi coerenti tra i diversi moduli e garantisce la tracciabilità tra il codice inglese e i diagrammi UML, che restano con i nomi italiani.

- **Stato:** in revisione (bozza verificata su `origin/claude-dev` @ `76420af`)
- **Data di approvazione:** *da inserire al merge della PR (#9)*
- **Gestione delle modifiche:** dopo l'approvazione, qualsiasi cambio di nome passa da una PR che aggiorna insieme questo glossario e il codice già portato su `dev`.
- **Requisito collegato:** `rnf-18` (Must — manutenibilità/modificabilità): sostituire scanner, archivio fuori catena o client blockchain non deve richiedere modifiche alle classi dei servizi.

## Regola dei nomi (Q13)

- **In inglese:** identificatori, goal Maven, parametri `-D` ed elementi del `pom.xml`, variabili d'ambiente `BEGRAPE_*`, chiavi di configurazione e del JSON, comandi della CLI e nomi degli script.
- **In italiano:** commenti nel codice, annotazioni `@DisplayName` e testo rivolto all'utente finale (messaggi d'errore nel formato `«causa. Azione: ...»`, log, report del plugin, output della demo, `README.md` e file `docs/*.md`).
- **Eccezioni:** i nomi dello smart contract `BeGrapeLedger.sol` sono già in inglese e non vanno rinominati; i PDF già consegnati non si modificano.

---

## 1. Package (`it.team34.begrape.*`)

| Nome in `claude-dev` / UML | Nome inglese | Tipo | Note |
|---|---|---|---|
| `archivio` | `archive` | package | — |
| `cli` | `cli` | package | Invariato |
| `demone` | `daemon` | package | — |
| `dominio` | `types` | package | — |
| `errori` | `errors` | package | — |
| `esempi` | `examples` | package | — |
| `plugin` | `plugin` | package | Invariato |
| `porte` | `interfaces` | package | — |
| `registro` | `registry` | package | — |
| `registro.contratto` | `registry.contract` | package | — |
| `sbom` | `sbom` | package | Invariato |
| `scanner` | `scanner` | package | Invariato |
| `servizi` | `service` | package | — |
| `testkit` | `testkit` | package | Invariato |

---

## 2. Classi, record, enum, costanti e test

Tutti i 98 file `.java` presenti in `origin/claude-dev` @ `76420af` sono coperti. Dove non indicato diversamente, le classi di test seguono la classe corrispondente (`FlussoVerificaTest` → `VerificationFlowTest`, ecc.).

| Nome in `claude-dev` / UML | Nome inglese | Tipo | Note |
|---|---|---|---|
| `AccountNonAutorizzatoException` | `UnauthorizedAccountException` | eccezione | — |
| `Alert` | `Alert` | record | Invariato |
| `AppA` | `AppA` | esempio | Invariato |
| `ArchiviTest` | `ArchivesTest` | test | Proposta da confermare (non nella bozza di `#9`) |
| `ArchivioFileSystem` | `FileSystemArchive` | adattatore | — |
| `ArchivioInMemoria` | `InMemoryArchive` | kit di test | — |
| `ArchivioIpfs` | `IpfsArchive` | adattatore | — |
| `ArchivioIpfsIT` | `IpfsArchiveIT` | test IT | Segue `ArchivioIpfs` (proposta da confermare) |
| `ArchivioNonRaggiungibileException` | `ArchiveUnreachableException` | eccezione | — |
| `ArchivioSbom` | `SbomArchive` | porta | — |
| `AscoltatoreAlert` | `AlertListener` | porta | — |
| `BeGrape` | `BeGrape` | facciata | Invariato |
| `BeGrapeException` | `BeGrapeException` | eccezione | Invariato |
| `BeGrapeLedger` | `BeGrapeLedger` | wrapper contratto | Invariato; in UML è `SbomRegistry` (vedi §7) |
| `BeGrapeTest` | `BeGrapeTest` | test | Segue `BeGrape` |
| `CanaleLog` | `LogChannel` | demone | — |
| `CanaleNotifica` | `NotificationChannel` | demone | — |
| `CanaleWebhook` | `WebhookChannel` | demone | — |
| `ClientRegistro` | `RegistryClient` | porta | — |
| `ClientRegistroInMemoria` | `InMemoryRegistryClient` | kit di test | — |
| `ClientRegistroWeb3j` | `Web3jRegistryClient` | adattatore | — |
| `ClientRegistroWeb3jTest` | `Web3jRegistryClientTest` | test | Segue `ClientRegistroWeb3j` |
| `CodificaId` | `IdCodec` | registro | — |
| `Componente` | `Component` | record | — |
| `ComponenteGiaRegistratoException` | `ComponentAlreadyRegisteredException` | eccezione | — |
| `ComponenteNonRegistratoException` | `ComponentNotRegisteredException` | eccezione | — |
| `Configurazione` | `PluginConfiguration` | plugin | — |
| `ConfigurazioneDemone` | `DaemonConfiguration` | demone | — |
| `ConfigurazioneTest` | `PluginConfigurationTest` | test | Segue `Configurazione` |
| `CredenzialiMancantiException` | `MissingCredentialsException` | eccezione | — |
| `DecodificatoreErrori` | `RevertDecoder` | registro | — |
| `DecodificatoreErroriTest` | `RevertDecoderTest` | test | Segue `DecodificatoreErrori` |
| `DemoneAnvilTest` | `DaemonAnvilTest` | test | Proposta da confermare (non nella bozza di `#9`) |
| `DemoneNotifica` | `NotificationDaemon` | demone | — |
| `DemoneTest` | `DaemonTest` | test | Proposta da confermare (non nella bozza di `#9`) |
| `DipendenzaNonRegistrataException` | `DependencyNotRegisteredException` | eccezione | — |
| `DocumentoSbom` | `SbomDocument` | record | — |
| `Esito` | `Outcome` | record | Annidato in `ServizioRegistrazione` e in `FlussoVerifica` (`VerificationFlow`) |
| `EsitoVerifica` | `IntegrityOutcome` | enum | Costanti: `CONFORME`→`COMPLIANT`, `NON_CONFORME`→`NOT_COMPLIANT`, `NON_VERIFICABILE`→`NOT_VERIFIABLE` |
| `Fabbrica` | `AdapterFactory` | plugin | — |
| `FlussoVerifica` | `VerificationFlow` | plugin | — |
| `FlussoVerificaTest` | `VerificationFlowTest` | test | Segue `FlussoVerifica` |
| `GasStimato` | `EstimatedGas` | registro | Annidata in `ClientRegistroWeb3j` |
| `GeneratoreSbom` | `SbomGenerator` | plugin | — |
| `GeneratoreSbomTest` | `SbomGeneratorTest` | test | Segue `GeneratoreSbom` |
| `Grafi` | `Graphs` | test | — |
| `Gravita` | `Severity` | enum | Costanti `UNKNOWN`…`CRITICAL` invariate |
| `IdentificativoNonValidoException` | `InvalidIdentifierException` | eccezione | — |
| `Impronta` | `Sha256` | sbom | — |
| `INDIRIZZO_REGISTRO` | `REGISTRY_ADDRESS` | costante | In `BeGrape`; valore predefinito, letto anche dal demone |
| `Interruzione` | `Interruption` | eccezione | Annidata in `FlussoVerifica` |
| `LettoreReportGrype` | `GrypeOutputReader` | scanner | — |
| `LettoreSbom` | `SbomReader` | sbom | — |
| `LivelloB` | `LevelB` | esempio | — |
| `LivelloC` | `LevelC` | esempio | — |
| `LivelloD` | `LevelD` | esempio | — |
| `NodoAnvil` | `AnvilNode` | kit di test | — |
| `OrdinatoreTopologico` | `TopologicalSorter` | sbom | — |
| `OrigineVulnerabilita` | `FindingSource` | enum | Costanti: `SCANNER`→`SCANNER`, `REGISTRO`→`REGISTRY` |
| `ParametroNonValidoException` | `InvalidParameterException` | plugin | Attenzione: omonimo di `java.security.InvalidParameterException` |
| `PrestazioniIT` | `PerformanceIT` | test IT | — |
| `Principale` | `Main` | demone | — |
| `Purl` | `Purl` | record | Invariato |
| `PurlNonValidoException` | `InvalidPurlException` | eccezione | — |
| `RegistroNonRaggiungibileException` | `RegistryUnreachableException` | eccezione | — |
| `ReteNonConsentitaException` | `NetworkNotAllowedException` | eccezione | — |
| `RichiestaRegistrazione` | `RegistrationRequest` | record | — |
| `Riepilogo` | `Summary` | record | Annidato in `ServizioRiscansione` |
| `RigaReport` | `ReportLine` | plugin | — |
| `RiscansionaMojo` | `RescanMojo` | plugin | — |
| `RiscansionaMojoTest` | `RescanMojoTest` | test | Segue `RiscansionaMojo` |
| `RisultatoVerifica` | `IntegrityResult` | record | — |
| `Ruolo` | `Role` | enum | Costanti: `REGISTRANTE`→`REGISTRANT`, `SEGNALATORE`→`REPORTER` |
| `SbomNonValidaException` | `InvalidSbomException` | eccezione | — |
| `SbomTest` | `SbomTest` | test | Invariato (proposta da confermare) |
| `Scanner` | `Scanner` | porta | Invariato |
| `ScannerFinto` | `FakeScanner` | kit di test | — |
| `ScannerGrype` | `GrypeScanner` | adattatore | — |
| `ScannerGrypeRealeTest` | `RealGrypeScannerTest` | test | Proposta da confermare (non nella bozza di `#9`) |
| `ScannerGrypeTest` | `GrypeScannerTest` | test | Segue `ScannerGrype` |
| `ScannerNonCompatibileException` | `IncompatibleScannerException` | eccezione | — |
| `ScrittoreSbom` | `SbomWriter` | sbom | — |
| `Segnalazione` | `VulnerabilityReport` | record | — |
| `SegnalazioneNonAttivaException` | `ReportNotActiveException` | eccezione | — |
| `ServiziVariTest` | `IntegrityServiceTest`, `RescanServiceTest`, `RoleServiceTest` | test | Divisa in tre classi di test |
| `ServizioInterrogazione` | `QueryService` | servizio | — |
| `ServizioInterrogazioneTest` | `QueryServiceTest` | test | Segue `ServizioInterrogazione` |
| `ServizioRegistrazione` | `RegistrationService` | servizio | — |
| `ServizioRegistrazioneTest` | `RegistrationServiceTest` | test | Segue `ServizioRegistrazione` |
| `ServizioRiscansione` | `RescanService` | servizio | — |
| `ServizioRuoli` | `RoleService` | servizio | — |
| `ServizioSegnalazione` | `ReportingService` | servizio | — |
| `ServizioSegnalazioneTest` | `ReportingServiceTest` | test | Segue `ServizioSegnalazione` |
| `ServizioVerificaIntegrita` | `IntegrityService` | servizio | — |
| `Sottoscrizione` | `Subscription` | porta | — |
| `StatoSicurezza` | `SecurityStatus` | record | Tipo annidato `Stato` {`NON_REGISTRATO`, `INTEGRO`, `COLPITO`, `VULNERABILE`} → `Status` {`NOT_REGISTERED`, `CLEAN`, `AFFECTED`, `VULNERABLE`}; record `Voce` → `Entry` |
| `StrumentoBeGrape` | `BeGrapeCli` | cli | — |
| `StrumentoBeGrapeTest` | `BeGrapeCliTest` | test | Segue `StrumentoBeGrape` |
| `URL_IPFS` | `IPFS_URL` | costante | In `BeGrape`; valore predefinito |
| `URL_NODO` | `NODE_URL` | costante | In `BeGrape`; valore predefinito, letto anche dal demone |
| `Uscita` | `Output` | plugin | — |
| `VerificaMojo` | `VerifyMojo` | plugin | — |
| `VerificaMojoTest` | `VerifyMojoTest` | test | Segue `VerificaMojo` |
| `Vulnerabilita` | `Vulnerability` | record | — |
| `VulnerabilitaGiaSegnalataException` | `VulnerabilityAlreadyReportedException` | eccezione | — |

---

## 3. Componenti dei record e metodi (porte, servizi, facciata, builder)

| Nome in `claude-dev` / UML | Nome inglese | Tipo | Note |
|---|---|---|---|
| `analizza()` | `scan()` | metodo | — |
| `archivia()` | `store()` | metodo | — |
| `archivio()` | `archive()` | builder | — |
| `archivioDa()` | `archiveFrom()` | metodo | Statico in `BeGrape` |
| `attiva()` | `isActive()` | metodo | — |
| `avvia()` | `start()` | metodo | Statico in `Principale` |
| `avvisi()` | `warnings()` | builder | — |
| `avviso()` | `warning()` | metodo | Di `Uscita` |
| `azioneCorrettiva()` | `correctiveAction()` | metodo | — |
| `blocco` | `block` | componente record | — |
| `causa()` | `reason()` | metodo | Evita confusione con `Throwable.getCause()` |
| `colpito` | `affected` | componente record | — |
| `componente()` | `component()` | metodo | — |
| `componenteOrigine` | `originComponent` | componente record | In `RigaReport` |
| `componenti` | `components` | componente record | — |
| `concedi()` | `grant()` | metodo | — |
| `concediRuolo()` | `grantRole()` | metodo | — |
| `credenziali()` | `credentials()` | builder | — |
| `data` | `reportedAt` | componente record | — |
| `dataBaseDati()` | `databaseDate()` | metodo | — |
| `dataRegistrazione` | `registeredAt` | componente record | — |
| `dipendentiDiretti()` | `directDependents()` | metodo | — |
| `dipendentiTransitivi()` | `transitiveDependents()` | metodo | — |
| `dipendenze` | `dependencies` | componente record | — |
| `dipendenzeDi()` | `dependenciesOf()` | metodo | — |
| `dipendenzeDirette()` | `directDependencies()` | metodo | — |
| `dipendenzeTransitive()` | `transitiveDependencies()` | metodo | — |
| `disponibile()` | `isAvailable()` | metodo | — |
| `distribuisci()` | `deploy()` | metodo | Statico in `ClientRegistroWeb3j` |
| `errori` | `errors` | componente record | — |
| `esegui()` | `run()` | metodo | — |
| `esito` | `outcome` | componente record | — |
| `fallita` | `failed` | componente record | In `Esito` di `FlussoVerifica` |
| `giaPresenti` | `alreadyPresent` | componente record | — |
| `gravita` | `severity` | componente record | — |
| `gravitaEfficace` | `effectiveSeverity` | componente record | — |
| `hashAtteso` | `expectedHash` | componente record | — |
| `hashCalcolato` | `computedHash` | componente record | — |
| `hashSbom` | `sbomHash` | componente record | — |
| `hashTransazione` | `transactionHash` | componente record | — |
| `idVulnerabilita` | `vulnerabilityId` | componente record | — |
| `ignorate` | `ignored` | componente record | — |
| `indirizzoRegistro()` | `registryAddress()` | builder | — |
| `leggi()` | `read()` | metodo | Statico in `ConfigurazioneDemone` |
| `licenza` | `license` | componente record | — |
| `licenzaDi()` | `licenseOf()` | metodo | — |
| `licenze` | `licenses` | componente record | — |
| `lotti()` | `batches()` | metodo | — |
| `nonAnalizzati` | `notScanned` | componente record | In `Esito` di `FlussoVerifica` |
| `nonRegistrati` | `notRegistered` | componente record | In `Esito` di `FlussoVerifica` |
| `normalizzaId()` | `normalizeId()` | metodo | — |
| `numeroComponenti()` | `componentCount()` | metodo | — |
| `nuoveSegnalazioni` | `newReports` | componente record | — |
| `origine` | `origin` | componente record | — |
| `percorso` | `path` | componente record | — |
| `progetto` | `project` | componente record | — |
| `progettoRegistrato` | `projectRegistered` | componente record | In `Esito` di `FlussoVerifica` |
| `purlAllIndice()` | `purlAt()` | metodo | — |
| `recupera()` | `retrieve()` | metodo | — |
| `registra()` | `register()` | metodo | — |
| `registraBatch()` | `registerBatch()` | metodo | — |
| `registrante` | `registrant` | componente record | — |
| `registraSbom()` | `registerSbom()` | metodo | — |
| `registrati` | `registered` | componente record | In `Esito` |
| `registrato()` | `isRegistered()` | metodo | — |
| `registro()` | `registry()` | builder | — |
| `registroDisponibile()` | `isRegistryAvailable()` | metodo | Della facciata `BeGrape`, non del builder |
| `revoca()` | `revoke()` | metodo | — |
| `revocaRuolo()` | `revokeRole()` | metodo | — |
| `riepilogo` | `summary` | componente record | In `Esito` di `FlussoVerifica` |
| `riferimento` | `sbomRef` | componente record | — |
| `riferimentoProgetto` | `projectRef` | componente record | In `Esito` |
| `righe` | `lines` | componente record | In `Esito` di `FlussoVerifica` |
| `riscansiona()` | `rescan()` | metodo | Della facciata `BeGrape`; il goal Maven omonimo è in §4 |
| `ritira()` | `withdraw()` | metodo | — |
| `ritirata` | `withdrawn` | componente record | In `Segnalazione` e `RigaReport` |
| `scartati` | `discarded` | componente record | In `Esito` |
| `segnala()` | `report()` | metodo | — |
| `segnalataAttiva()` | `isActivelyReported()` | metodo | — |
| `segnalatore` | `reporter` | componente record | — |
| `segnalazioni()` | `reports()` | metodo | — |
| `sottoscrivi()` | `subscribe()` | metodo | — |
| `stato` | `status` | componente record | — |
| `statoSicurezza()` | `securityStatus()` | metodo | — |
| `suAlert()` | `onAlert()` | metodo | — |
| `superaSoglia()` | `exceedsThreshold()` | metodo | Di `RigaReport` |
| `testo()` | `text()` | metodo | Di `Gravita` e `RigaReport` |
| `urlNodo()` | `nodeUrl()` | builder | — |
| `verifica()` | `verify()` | metodo | — |
| `verificaIntegrita()` | `verifyIntegrity()` | metodo | — |
| `versione()` | `version()` | metodo | — |
| `voci` | `entries` | componente record | — |

---

## 4. Plugin Maven e proprietà POM

| Nome in `claude-dev` | Nome inglese | Tipo | Note |
|---|---|---|---|
| `begrape.falliSeRegistroIrraggiungibile` | `begrape.failIfRegistryUnreachable` | parametro `-D` | Verificato in `origin/claude-dev` |
| `begrape.fileChiaveRegistrante` | `begrape.registrantKeyFile` | parametro `-D` | Verificato in `origin/claude-dev` |
| `begrape.fileChiaveSegnalatore` | `begrape.reporterKeyFile` | parametro `-D` | Verificato in `origin/claude-dev` |
| `begrape.indirizzoRegistro` | `begrape.registryAddress` | parametro `-D` | Verificato in `origin/claude-dev` |
| `begrape.percorsoGrype` | `begrape.grypePath` | parametro `-D` | Verificato in `origin/claude-dev` |
| `begrape.soglia` | `begrape.threshold` | parametro `-D` | Verificato in `origin/claude-dev` |
| `begrape.timeoutSecondi` | `begrape.timeoutSeconds` | parametro `-D` | Verificato in `origin/claude-dev` |
| `begrape.urlIpfs` | `begrape.ipfsUrl` | parametro `-D` | Verificato in `origin/claude-dev` |
| `begrape.urlNodo` | `begrape.nodeUrl` | parametro `-D` | Verificato in `origin/claude-dev` |
| `jacoco.soglia` | `jacoco.threshold` | proprietà POM | `pom.xml` (valore `0.80`) |
| `riscansiona` | `rescan` | goal Maven | — |
| `verifica` | `verify` | goal Maven | — |

---

## 5. Variabili d'ambiente (`BEGRAPE_*`)

Tutte le 10 variabili presenti in `origin/claude-dev` @ `76420af`.

| Nome in `claude-dev` | Nome inglese | Tipo | Note |
|---|---|---|---|
| `BEGRAPE_CHIAVE_ADMIN` | `BEGRAPE_ADMIN_KEY` | variabile d'ambiente | — |
| `BEGRAPE_CHIAVE_REGISTRANTE` | `BEGRAPE_REGISTRANT_KEY` | variabile d'ambiente | — |
| `BEGRAPE_CHIAVE_SEGNALATORE` | `BEGRAPE_REPORTER_KEY` | variabile d'ambiente | — |
| `BEGRAPE_CONFIG_DEMONE` | `BEGRAPE_DAEMON_CONFIG` | variabile d'ambiente | Percorso file `daemon.properties` in Docker |
| `BEGRAPE_INDIRIZZO_REGISTRO` | `BEGRAPE_REGISTRY_ADDRESS` | variabile d'ambiente | — |
| `BEGRAPE_PERCORSO_GRYPE` | `BEGRAPE_GRYPE_PATH` | variabile d'ambiente | — |
| `BEGRAPE_REGISTRANTE` | `BEGRAPE_REGISTRANT` | variabile d'ambiente | Indirizzo account |
| `BEGRAPE_SEGNALATORE` | `BEGRAPE_REPORTER` | variabile d'ambiente | Indirizzo account |
| `BEGRAPE_URL_IPFS` | `BEGRAPE_IPFS_URL` | variabile d'ambiente | — |
| `BEGRAPE_URL_NODO` | `BEGRAPE_NODE_URL` | variabile d'ambiente | — |

---

## 6. Demone, CLI, script, Docker, esempi e test di integrazione

| Nome in `claude-dev` | Nome inglese | Tipo | Note |
|---|---|---|---|
| `begrape-demone` | `begrape-daemon` | immagine Docker | — |
| `begrape-sviluppo` | `begrape-dev` | immagine Docker | — |
| `blocco` | `block` | chiave JSON demone | — |
| `canale` | `channel` | chiave `daemon.properties` | Valori `log` e `webhook` invariati |
| `colpito` | `affected` | chiave JSON demone | — |
| `demone` | `daemon` | servizio e profilo Docker | — |
| `demone.err` | `daemon.err` | file stderr (`demo/demo.sh`) | Proposta da confermare |
| `demone.properties` | `daemon.properties` | file configurazione demone | Chiavi `webhook.url`, `log.file` e flag `--config` invariati |
| `docker/Dockerfile.demone` | `docker/Dockerfile.daemon` | Dockerfile | — |
| `docker/esegui.sh` | `docker/run.sh` | script Docker | Comandi: `immagini`→`images`, `copertura`→`coverage`, `demone`→`daemon`, `ferma`→`stop`; invariati `grype-db`, `test`, `it`, `gas`, `demo` |
| `docs/genera-tracciabilita.py` | `docs/generate-traceability.py` | script Python | — |
| `examples/app-a` | `examples/app-a` | esempio | Invariato |
| `examples/livello-b` | `examples/level-b` | esempio | — |
| `examples/livello-c` | `examples/level-c` | esempio | — |
| `examples/livello-d` | `examples/level-d` | esempio | — |
| `examples/vulnerabile-log4j` | `examples/vulnerable-log4j` | esempio | — |
| `gravita` | `severity` | chiave JSON demone | — |
| `idVulnerabilita` | `vulnerabilityId` | chiave JSON demone | — |
| `indirizzoRegistro` | `registryAddress` | chiave `daemon.properties` | — |
| `origine` | `origin` | chiave JSON demone | — |
| `purl.osservati` | `purl.watched` | chiave `daemon.properties` | — |
| `ritira` | `withdraw` | comando CLI | — |
| `src/smart-contract/script/ConcediRuoli.s.sol` | `src/smart-contract/script/GrantRoles.s.sol` | script Foundry | — |
| `src/smart-contract/script/genera-wrapper.sh` | `src/smart-contract/script/generate-wrapper.sh` | script shell | — |
| `src/smart-contract/script/tabella-gas.sh` | `src/smart-contract/script/gas-table.sh` | script shell | — |
| `segnala` | `report` | comando CLI | — |
| `servizi` | `services` | profilo Docker | — |
| `begrape-maven-plugin/src/it/log4j-corretto` | `begrape-maven-plugin/src/it/log4j-fixed` | test di integrazione | — |
| `begrape-maven-plugin/src/it/log4j-vulnerabile` | `begrape-maven-plugin/src/it/log4j-vulnerable` | test di integrazione | — |
| `stato` | `status` | comando CLI | — |
| `strumenti` | `tools` | profilo Docker | — |
| `sviluppo` | `dev` | servizio Docker | — |
| `timeoutSecondi` | `timeoutSeconds` | chiave `daemon.properties` | — |
| `transazione` | `transaction` | chiave JSON demone | — |
| `urlNodo` | `nodeUrl` | chiave `daemon.properties` | — |
| `verifica` | `verify` | comando CLI | — |
| `—` (assente in `claude-dev`) | `content` | chiave JSON demone | Solo nel canale `webhook`: riassunto leggibile dell'alert, richiesta da Discord |
| `—` (assente in `claude-dev`) | `text` | chiave JSON demone | Solo nel canale `webhook`: stesso riassunto di `content`, richiesta da Slack |
| `—` (assente in `claude-dev`) | `webhook.timeoutSeconds` | chiave `daemon.properties` | Attesa per ogni tentativo del webhook (predefinito 5 s); `timeoutSeconds` vale solo per il nodo |

*Note:* restano invariati `demo/demo.sh`, `begrape-daemon.jar`, `webhook.url`, `log.file`, i valori `log`/`webhook` e `--config`. La libreria esterna `src/smart-contract/lib/forge-std/scripts/vm.py` non si modifica. Confermare con il gruppo se mantenere invariati `docs/gas/misure.csv` e `misure.md` (output del contributo C4 / issue `#43`).

---

## 7. Smart contract: corrispondenze UML / §5.2 ↔ `BeGrapeLedger.sol`

Ricavate da `docs/note-implementazione.md` §1–§2 (`origin/claude-dev` @ `76420af`). Il contratto è già in inglese ed è la fonte di verità.

| Diagrammi UML / §5.2 | `BeGrapeLedger.sol` (codice) | Tipo | Note |
|---|---|---|---|
| `Alert(affected, origin, affectedPurl, originPurl, vulnId, severity)` | `Alert(componentId, vulnId, componentPurl, originPurl, severity)` | evento | I quattro dati richiesti sono tutti nell'evento (`rf-08_04`, `rf-09_02`); manca solo l'id dell'origine, che è `keccak256(originPurl)` |
| `componentCount` / `componentIdAt` | *assenti* | funzione | Sostituite dai log `ComponentRegistered` (`rf-14_01`) |
| `Component.purl`, `Component.license` (storage) | `Component.purl` in storage; `license` solo in evento `ComponentRegistered` | campo / evento | Il purl serve all'evento `Alert` (`rf-08_04`); la licenza resta fuori per ridurre il gas (`rf-06_01`, `rf-07_01`). La libreria li legge entrambi dai log |
| `ComponentNotRegistered` | `NotRegistered` | errore | Solo nome diverso (`rf-08_01`, `rf-05_03`) |
| `DependencyNotRegistered` | `DependencyNotRegistered` | errore | Invariato; causa revert del batch (`rf-06_03`) |
| `EmptyPurl` | *assente* (c'è `EmptyVulnId`) | errore | Il purl è validato lato libreria prima della transazione (`rnf-13`) |
| `getComponent(id)` (con `exists=false`) | `isRegistered(id)` + `getComponent(id)` (revert `NotRegistered`) | funzione | La libreria chiama prima `isRegistered` (`rf-07_06`) |
| `getDependents(id)` | `getDependents(id, offset, limit)` + `getDependentsCount(id)` | funzione | Paginazione (`rf-07_04`) |
| `idOf(purl)` | *assente* | funzione | Calcolata in Java con `keccak256(purl)` (`Hash.sha3`) |
| `register(ComponentInput)` | `register(purl, license, sbomHash, sbomRef, deps)` | funzione | Parametri separati; revert `AlreadyRegistered` (`rf-06_02`) |
| `registerBatch` | `registerBatch(ComponentRegistration[])` | funzione | Salta i già registrati e restituisce i nuovi (`rf-06_07`, `rf-06_11`) |
| `report(bytes32 componentId, string vulnId, s)` | `report(string purl, bytes32 vulnId, s)` | funzione | `vulnId` ASCII allineato a sinistra in `bytes32` (≤ 32 caratteri, `rf-08_01`) |
| `sbomRef` (struct del componente) | `string sbomRef` in `ComponentRegistration`, `register` e `ComponentRegistered` | campo / parametro | Aggiunto senza scrittura in storage (`rf-06_05`, `rf-06_06`) |
| `SbomRegistry` | `BeGrapeLedger` | contratto | `src/smart-contract/BeGrapeLedger.sol` |
| `Severity {Low..Critical}` | `Severity {Unknown, Negligible, Low, Medium, High, Critical}` | enum | Esteso a 6 livelli (`rf-08_01`); la libreria segnala solo `Low`–`Critical` |
| `VulnerabilityReported(..., timestamp)` | `VulnerabilityReported(...)` (senza `timestamp`) | evento | La data è quella del blocco (`rf-12_03`) |
| `withdraw(componentId, vulnId)` | `withdraw(purl, vulnId)` | funzione | Errori: `NotReported`, `NotOriginalReporter`, `AlreadyWithdrawn` (`rf-08_10`) |
| `—` (assente in §5.2) | `firstDependentSince` | funzione | Non usata dalla libreria (prevista per `rf-08_06`, fuori perimetro) |
| `—` (assenti in §5.2) | `SelfDependency`, `DuplicateDependency` | errore | Mantiene il grafo aciclico e senza archi doppi |

*Note tecniche del contratto:* compilato con `solc_version = "0.8.28"` (ottimizzatore spento), `AccessControl` di OpenZeppelin `5.7.0`, `forge-std` `v1.11.0`, DFS iterativa con transient storage (`tload`/`tstore`), non aggiornabile (`rnf-33`, `rf-11_03`).
