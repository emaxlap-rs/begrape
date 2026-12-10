# Tracciabilità dei requisiti Must

Generato da `docs/genera-tracciabilita.py` leggendo i `@Tag` dei test Java e i nomi `test_rf_*`/`test_rnf_*` dei test Foundry. 61 requisiti funzionali e 23 non funzionali Must, tutti con almeno un test o una verifica motivata.

Percorsi del codice: `core/` = `begrape-core/.../begrape/`, `plugin/` = `begrape-maven-plugin/.../plugin/`, `demone/` = `begrape-daemon/.../demone/`, `BeGrapeLedger.sol` = `src/smart-contract/`.

| Requisito | Descrizione | Codice | Test / verifica |
|---|---|---|---|
| rf-01_01 | SBOM CycloneDX 1.7 nella fase verify | plugin/GeneratoreSbom, VerificaMojo | `GeneratoreSbomTest`, `SbomTest`, `VerificaMojoTest` |
| rf-01_04 | componenti e dipendenze dirette dalla SBOM | core/sbom/LettoreSbom, plugin/GeneratoreSbom | `GeneratoreSbomTest`, `SbomTest` |
| rf-02_01 | per ogni componente: registrato? stato | plugin/FlussoVerifica, core/ServizioInterrogazione.statoSicurezza | `FlussoVerificaTest`, `ServizioInterrogazioneTest` |
| rf-02_02 | Grype su tutti i componenti | plugin/FlussoVerifica, core/scanner/ScannerGrype | `FlussoVerificaTest`, `ScannerGrypeRealeTest` |
| rf-02_03 | senza Grype: registro + non analizzati | plugin/FlussoVerifica | `FlussoVerificaTest`, `ScannerGrypeTest` |
| rf-02_05 | id, purl, gravità per vulnerabilità | core/scanner/LettoreReportGrype | `FlussoVerificaTest`, `ScannerGrypeTest` |
| rf-02_06 | report nel log con origine | plugin/RigaReport, FlussoVerifica | `FlussoVerificaTest` |
| rf-03_01 | soglia, predefinita high | plugin/Configurazione | `ConfigurazioneTest`, `FlussoVerificaTest`, `SbomTest` |
| rf-03_02 | fallisce su vulnerabilità dello scanner ≥ soglia | plugin/FlussoVerifica | `FlussoVerificaTest`; IT invoker log4j-vulnerabile |
| rf-03_03 | fallisce su registro vulnerabile/colpito ≥ soglia | plugin/FlussoVerifica | `FlussoVerificaTest`; demo passo 6 |
| rf-03_04 | altrimenti la build prosegue | plugin/FlussoVerifica | `FlussoVerificaTest`; IT invoker log4j-corretto |
| rf-04_01 | basta dichiararlo nel pom | plugin/VerificaMojo (@Mojo defaultPhase VERIFY) | `VerificaMojoTest`; IT invoker, demo |
| rf-04_03 | parametro errato → nome del parametro | plugin/Configurazione, ParametroNonValidoException | `ConfigurazioneTest`, `RiscansionaMojoTest`, `VerificaMojoTest` |
| rf-04_04 | registro irraggiungibile: fallisce o avvisa | plugin/FlussoVerifica | `ClientRegistroWeb3jTest`, `FlussoVerificaTest`, `RiscansionaMojoTest`, `VerificaMojoTest` |
| rf-04_05 | senza credenziali nessuna transazione | core/ClientRegistroWeb3j, plugin/FlussoVerifica | `BeGrapeTest`, `ClientRegistroWeb3jTest`, `FlussoVerificaTest` |
| rf-05_01 | API Java | core/BeGrape | `BeGrapeTest` |
| rf-05_02 | usabile senza Maven | core/BeGrape, cli/StrumentoBeGrape | `BeGrapeTest` |
| rf-05_03 | rifiuti del registro come eccezioni | core/registro/DecodificatoreErrori, errori/ | `ClientRegistroWeb3jTest`, `DecodificatoreErroriTest`, `FlussoVerificaTest`, `ServizioRegistrazioneTest` |
| rf-06_01 | purl, licenza, registrante, data, dipendenze | BeGrapeLedger.sol register; core/ClientRegistroWeb3j | `ClientRegistroWeb3jTest`, `ServizioInterrogazioneTest`, `test_rf_06_01_registrazioneMemorizzaCampi` |
| rf-06_02 | rifiuta purl già presente | BeGrapeLedger.sol AlreadyRegistered; core/ServizioRegistrazione.registra | `ClientRegistroWeb3jTest`, `ServizioRegistrazioneTest`, `test_rf_06_02_registerRifiutaPurlPresente` |
| rf-06_03 | rifiuta dipendenza non registrata | BeGrapeLedger.sol DependencyNotRegistered | `ClientRegistroWeb3jTest`, `ServizioRegistrazioneTest`, `test_rf_06_03_dipendenzaMancanteRevertDelBatch` |
| rf-06_04 | ordine topologico | core/sbom/OrdinatoreTopologico | `ServizioRegistrazioneTest`, `test_rf_06_04_ordineNelBatchDipendenzePrima` |
| rf-06_05 | SBOM fuori catena | core/archivio/ArchivioIpfs, ArchivioFileSystem | `ArchiviTest`, `ArchivioIpfsIT`, `FlussoVerificaTest`, `ServizioRegistrazioneTest` |
| rf-06_06 | hash SHA-256 e riferimento del progetto | BeGrapeLedger.sol sbomHash/sbomRef; core/ServizioRegistrazione | `ClientRegistroWeb3jTest`, `FlussoVerificaTest`, `ServizioRegistrazioneTest`, `test_rf_06_06_riferimentoSbomNellEvento` |
| rf-06_07 | ripetere non crea duplicati | BeGrapeLedger.sol registerBatch | `ClientRegistroWeb3jTest`, `ServizioRegistrazioneTest`, `test_rf_06_07_batchRipetutoSenzaDuplicati` |
| rf-06_08 | registra ogni componente non presente | core/ServizioRegistrazione | `FlussoVerificaTest`, `ServizioRegistrazioneTest` |
| rf-06_10 | niente SNAPSHOT | core/dominio/Purl.snapshot, ServizioRegistrazione | `FlussoVerificaTest`, `ServizioRegistrazioneTest` |
| rf-06_11 | dipendenze senza SBOM, riusate | BeGrapeLedger.sol registerBatch; ServizioRegistrazione | `ServizioRegistrazioneTest`, `test_rf_06_11_dipendenzaSenzaSbomRiusata` |
| rf-06_12 | progetto non registrato se la build fallisce | plugin/FlussoVerifica | `FlussoVerificaTest` |
| rf-07_01 | dati di registrazione da purl | core/ServizioInterrogazione.componente | `ClientRegistroWeb3jTest`, `ServizioInterrogazioneTest` |
| rf-07_02 | dipendenze dirette | BeGrapeLedger.sol getDependencies; ServizioInterrogazione | `ServizioInterrogazioneTest` |
| rf-07_03 | dipendenze transitive | core/ServizioInterrogazione.dipendenzeTransitive | `ServizioInterrogazioneTest` |
| rf-07_04 | dipendenti diretti | BeGrapeLedger.sol getDependents; ServizioInterrogazione | `ClientRegistroWeb3jTest`, `ServizioInterrogazioneTest`, `test_rf_07_04_dipendentiPaginati` |
| rf-07_05 | dipendenti transitivi | core/ServizioInterrogazione.dipendentiTransitivi | `ServizioInterrogazioneTest` |
| rf-07_06 | esito non registrato | BeGrapeLedger.sol isRegistered; StatoSicurezza.NON_REGISTRATO | `ClientRegistroWeb3jTest`, `ServizioInterrogazioneTest`, `test_rf_07_06_nonRegistrato` |
| rf-07_07 | letture senza credenziali | BeGrapeLedger.sol (view senza ruolo); ReadonlyTransactionManager | `ClientRegistroWeb3jTest`, `ServizioInterrogazioneTest`, `test_rf_07_07_lettureSenzaRuolo` |
| rf-08_01 | segnalazione low–critical | BeGrapeLedger.sol report; core/ServizioSegnalazione | `ClientRegistroWeb3jTest`, `ServizioSegnalazioneTest`, `test_rf_08_01_componenteNonRegistrato`, `test_rf_08_01_idVuotoRifiutato`, `test_rf_08_01_rf_08_02_segnalazione` |
| rf-08_02 | componente segnalato vulnerabile | core/ServizioInterrogazione.statoSicurezza | `ServizioInterrogazioneTest` |
| rf-08_03 | dipendenti colpiti | BeGrapeLedger.sol _propagate | `DemoneAnvilTest`, `ServizioInterrogazioneTest`, `test_rf_08_03_rf_08_04_alertCatenaQuattroLivelli` |
| rf-08_04 | evento per segnalato e colpiti | BeGrapeLedger.sol Alert; ClientRegistroWeb3j.alert | `ClientRegistroWeb3jTest`, `ServizioSegnalazioneTest` |
| rf-08_05 | un solo evento per componente | BeGrapeLedger.sol _seen (transient storage) | `ServizioSegnalazioneTest`, `test_rf_08_05_diamanteUnSoloAlertPerNodo` |
| rf-08_07 | niente secondo alert | BeGrapeLedger.sol AlreadyReported; ServizioSegnalazione | `ClientRegistroWeb3jTest`, `ServizioSegnalazioneTest`, `test_rf_08_07_doppiaSegnalazioneRifiutata` |
| rf-08_08 | il plugin segnala ciò che trova Grype | plugin/FlussoVerifica | `FlussoVerificaTest` |
| rf-08_09 | registrato dopo la segnalazione → colpito | core/ServizioInterrogazione (stato in lettura) | `ServizioInterrogazioneTest`, `test_rf_08_09_registratoDopoLaSegnalazione` |
| rf-08_10 | ritiro con traccia | BeGrapeLedger.sol withdraw; ServizioSegnalazione.ritira | `ClientRegistroWeb3jTest`, `FlussoVerificaTest`, `ServizioInterrogazioneTest`, `ServizioSegnalazioneTest`, `StrumentoBeGrapeTest`, `test_rf_08_10_ritiroERisegnalazione`, `test_rf_08_10_ritiroNonSegnalata`; demo passo 7 |
| rf-09_01 | sottoscrizione per purl | core/ClientRegistroWeb3j.sottoscrivi | `ClientRegistroWeb3jTest`, `DemoneAnvilTest`, `ServizioSegnalazioneTest` |
| rf-09_02 | consegna colpito, origine, id, gravità | core/dominio/Alert, ClientRegistroWeb3j.alert | `ClientRegistroWeb3jTest`, `DemoneAnvilTest`, `ServizioSegnalazioneTest` |
| rf-09_03 | demone inoltra al canale | demone/DemoneNotifica, CanaleLog, CanaleWebhook | `DemoneAnvilTest`, `DemoneTest`; demo passo 5 |
| rf-10_01 | stato con dettagli delle segnalazioni | core/dominio/StatoSicurezza, Segnalazione | `FlussoVerificaTest`, `ServizioInterrogazioneTest` |
| rf-11_01 | verifica hash della SBOM | core/ServizioVerificaIntegrita | `ServiziVariTest`, `StrumentoBeGrapeTest`; demo passo 8 |
| rf-11_02 | non verificabile distinto | core/dominio/EsitoVerifica | `ServiziVariTest`, `StrumentoBeGrapeTest` |
| rf-11_03 | hash non modificabile | BeGrapeLedger.sol (nessun setter) | `test_rf_11_03_hashInvariatoDopoRiregistrazione` |
| rf-12_01 | registrazione solo con ruolo | BeGrapeLedger.sol onlyRole(REGISTRANT_ROLE) | `ServizioRegistrazioneTest`, `test_rf_12_01_registrazioneSenzaRuoloRifiutata` |
| rf-12_02 | segnalazione solo con ruolo | BeGrapeLedger.sol onlyRole(REPORTER_ROLE) | `ServizioSegnalazioneTest`, `test_rf_12_02_segnalazioneSenzaRuoloRifiutata` |
| rf-12_03 | scrittura associata ad account e momento | BeGrapeLedger.sol eventi con indirizzo; registeredAt/reportedAt | `test_rf_12_03_scrittureAssociateAdAccount` |
| rf-13_01 | concessione ruoli | OZ AccessControl.grantRole; core/ServizioRuoli | `ClientRegistroWeb3jTest`, `ServiziVariTest`, `test_rf_13_01_rf_13_02_concessioneERevoca` |
| rf-13_02 | revoca ruoli | OZ AccessControl.revokeRole; core/ServizioRuoli | `ClientRegistroWeb3jTest`, `ServiziVariTest` |
| rf-13_03 | solo l'amministratore | OZ AccessControl | `ServiziVariTest`, `test_rf_13_03_soloAmministratoreGestisceRuoli` |
| rf-13_04 | deployer primo amministratore | BeGrapeLedger.sol costruttore; script/Deploy.s.sol | `test_rf_13_04_deploy_e_ruoli`, `test_rf_13_04_deployerAmministratore` |
| rf-13_05 | revoca non altera il passato | BeGrapeLedger.sol | `ServiziVariTest`, `test_rf_13_05_revocaNonAlteraDati` |
| rf-14_01 | riscansione | core/ServizioRiscansione, plugin/RiscansionaMojo | `RiscansionaMojoTest`, `ServiziVariTest` |
| rnf-01 | ≤ 30 s con 100 componenti | plugin/FlussoVerifica | `PrestazioniIT`; PrestazioniIT: 7,8 s locale, 10,3 s Docker |
| rnf-05 | report con tutte le vulnerabilità di Grype | plugin/FlussoVerifica | IT invoker log4j-vulnerabile/verify.groovy (confronto differenziale) |
| rnf-06 | timeout 30 s | core/ClientRegistroWeb3j, ArchivioIpfs | `ArchiviTest`, `ClientRegistroWeb3jTest`, `FlussoVerificaTest` |
| rnf-09 | stato cambia solo con il ruolo richiesto | BeGrapeLedger.sol onlyRole su ogni scrittura | test di rf-12_01, rf-12_02, rf-13_03 |
| rnf-10 | chiavi solo da env o file esterni | plugin/Configurazione | `ConfigurazioneTest`, `FlussoVerificaTest` |
| rnf-11 | versione e data della base dati di Grype | core/scanner/ScannerGrype, plugin/FlussoVerifica | `FlussoVerificaTest`, `ScannerGrypeTest` |
| rnf-13 | identificatori purl | core/dominio/Purl (packageurl-java) | `GeneratoreSbomTest`, `SbomTest`, `ServizioRegistrazioneTest` |
| rnf-16 | causa + azione correttiva | core/errori/BeGrapeException | `DecodificatoreErroriTest` |
| rnf-17 | testabili senza componenti reali | core test-jar testkit/ (fake) | `BeGrapeTest`, `DemoneTest`; tutti i test di servizi, plugin e demone |
| rnf-18 | sostituibilità degli adattatori | core/porte/ | `BeGrapeTest` |
| rnf-19 | copertura ≥ 80% | pom.xml (jacoco:check 0,80 per modulo) | mvn verify; forge coverage 100% |
| rnf-20 | Java 21 + Maven | pom.xml (enforcer [21,), release 21) | verificato dalla build |
| rnf-21 | smart contract EVM | BeGrapeLedger.sol | tutti i test Foundry |
| rnf-22 | Grype processo esterno | core/scanner/ScannerGrype (ProcessBuilder) | `ScannerGrypeTest` |
| rnf-25 | solo rete locale | core/ClientRegistroWeb3j (chainId 31337), script/*.s.sol | `ClientRegistroWeb3jTest`, `test_rnf_25_script_rifiutano_reti_non_locali` |
| rnf-26 | SBOM leggibile da macchina | plugin/GeneratoreSbom (CycloneDX JSON) | `SbomTest` |
| rnf-28 | nessun dato personale on-chain | BeGrapeLedger.sol | ispezione: lo storage contiene solo indirizzi, hash, date; i purl sono di componenti |
| rnf-29 | SBOM senza dati personali | plugin/GeneratoreSbom | `GeneratoreSbomTest`, `SbomTest` |
| rnf-30 | componenti vulnerabili solo in progetti di test | examples/, begrape-maven-plugin/src/it/ | ispezione: maven.deploy.skip in ogni esempio; nessuna pubblicazione di immagini o artefatti |
| rnf-31 | demone senza chiavi | demone/ConfigurazioneDemone, docker/Dockerfile.demone | `DemoneTest` |
| rnf-32 | Grype ≥ 0.115.0 e JDK 21 | core/scanner/ScannerGrype.VERSIONE_MINIMA; enforcer | `ScannerGrypeRealeTest`, `ScannerGrypeTest` |
| rnf-33 | contratto non aggiornabile | BeGrapeLedger.sol | ispezione: niente proxy, delegatecall, selfdestruct; test rf-11_03 |
| rnf-34 | misura del gas | test/GasBenchmark.t.sol | `test_rnf_34_misure_gas`; docs/gas/misure.md |
