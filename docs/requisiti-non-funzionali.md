# Verifica dei requisiti non funzionali

Misure e controlli della #42 (attività A17 della WBS), ripetuti con la #98. La tabella finale elenca tutti i 23
requisiti non funzionali Must con il test che li verifica o, se un test non basta, con la nota d'ispezione.

## Prestazioni (rnf-01)

Limite: 30 s aggiunti a `mvn verify` per un progetto con 100 componenti già registrati.

| Ambiente | Tempo misurato | Data |
|---|---|---|
| Locale, WSL2 | 3,1 s | 27/12/2026 |
| Docker, WSL2 | 3,4 s | 27/12/2026 |
| Locale, portatile Linux a batteria | da 23,6 a 30,3 s (6 prove, una oltre il limite) | 28/12/2026 |
| Docker, portatile Linux a batteria | da 17,2 a 18,5 s (3 prove) | 28/12/2026 |

Sul portatile quasi tutto il tempo serve a Grype per caricare la base dati (4,2 GB), che non restava nella cache del
disco: una scansione ha letto 6,5 GB ed è durata 17,9 s, contro 2,8 s con la base dati in RAM. Se la memoria libera è
poca e il disco è lento, il limite si può quindi superare.

La misura è fatta da `PerformanceIT`: 100 componenti più il progetto su un registro appena distribuito, Anvil locale e
Grype reale con la base dati già aggiornata. Comprende la scrittura e la rilettura della SBOM, la lettura del registro, la
scansione con Grype, il report e la decisione. È quindi il tempo **aggiunto** dal plugin, non la durata della build. Non
comprende la risoluzione delle dipendenze e la lettura delle licenze dai POM.

Per ripeterla in Docker:

```bash
docker/run.sh grype-db
docker/run.sh it
```

In locale servono JDK 21, Maven 3.9, Anvil e Grype:

```bash
grype db update
mvn -B verify -Pit -pl begrape-maven-plugin -am -Dit.test=PerformanceIT -Dfailsafe.failIfNoSpecifiedTests=false \
    -Dtest=NessunTest -Dsurefire.failIfNoSpecifiedTests=false -Dinvoker.skip=true -Djacoco.skip=true
```

## Copertura delle righe (rnf-19)

Limite: 80 % per ogni modulo e per il contratto. Si misura con `docker/run.sh coverage`, senza contare i test di
integrazione del profilo `it`. È escluso solo il wrapper del contratto generato da web3j. Valori del 29/12/2026.

| Parte | Righe coperte |
|---|---|
| Libreria (`begrape-core`) | 96,1 % |
| Plugin (`begrape-maven-plugin`) | 96,2 % |
| Demone (`begrape-daemon`) | 88,6 % |
| Contratto (`BeGrapeLedger.sol`) | 100,00 % |

Per i moduli Java la soglia è anche imposta da JaCoCo: sotto l'80 % `mvn verify` fallisce, quindi fallisce anche la CI.

## Chiavi private (rnf-10)

Una chiave privata è una sequenza di 64 cifre esadecimali. Questo comando la cerca nei file della repository, librerie di
terze parti e wrapper generato esclusi:

```bash
git grep -nIE '[0-9a-fA-F]{64}' -- ':!begrape-ledger/lib' ':!*/registry/contract/*'
```

Trova solo due righe, in `SbomTest` e `InMemoryRegistryClientTest`: sono hash SHA-256 attesi dai test, non chiavi. Lo
stesso controllo sull'intera storia di Git, tutti i branch compresi, non trova altro.

- Il mnemonico `test test … junk` in `AnvilNode` e `docker/run.sh` è quello pubblico predefinito di Anvil: i suoi account
  valgono solo su una rete locale.
- Nella libreria `forge-std`, in `begrape-ledger/lib`, compare la chiave dell'account 0 di Anvil, anch'essa pubblica e solo di prova.
- `.env`, `*.key` e `begrape-ledger/broadcast/` sono esclusi da `.gitignore`.

## Requisiti Must e verifica

| Requisito | Cosa chiede | Test | Ispezione o misura |
|---|---|---|---|
| rnf-01 | al massimo 30 s aggiunti con 100 componenti | `PerformanceIT` | misura in «Prestazioni» |
| rnf-05 | report con tutte le vulnerabilità di Grype | `src/it/log4j-vulnerable`, `GrypeOutputReaderTest`, `GrypeScannerTest` | — |
| rnf-06 | attesa interrotta dopo 30 s | `ArchivesTest`, `Web3jRegistryClientTest`, `VerificationFlowTest` | — |
| rnf-09 | il registro cambia solo con il ruolo richiesto | `test_rf_12_01_registrationWithoutRoleRejected`, `test_rf_12_02_reportWithoutRoleRejected`, `test_rf_13_03_onlyAdministratorManagesRoles` | — |
| rnf-10 | chiavi mai in pom, configurazione, log e report | `PluginConfigurationTest`, `VerificationFlowTest` | ricerca in «Chiavi private» |
| rnf-11 | versione di Grype e data della base dati nel report | `GrypeOutputReaderTest`, `GrypeScannerTest`, `VerificationFlowTest` | — |
| rnf-13 | identificatori conformi a purl | `PurlTest`, `SbomTest`, `SbomGeneratorTest`, `RegistrationServiceTest`, `QueryServiceTest`, `ReportingServiceTest`, `GrypeOutputReaderTest` | — |
| rnf-16 | errori con causa e azione correttiva | `BeGrapeExceptionTest`, `RevertDecoderTest`, `GrypeScannerTest`, `RescanMojoTest`, `DaemonConfigurationTest` | — |
| rnf-17 | servizi e demone testabili senza componenti reali | `BeGrapeTest`, `InMemoryRegistryClientTest`, `DaemonTest` | i test dei servizi usano solo il kit `testkit` |
| rnf-18 | adattatori sostituibili senza toccare i servizi | `BeGrapeTest` | i servizi dipendono solo dalle interfacce in `interfaces` |
| rnf-19 | copertura di almeno l'80 % delle righe | soglia di JaCoCo in `mvn verify` | misura in «Copertura delle righe» |
| rnf-20 | Java 21 e Maven | build della CI | regole di `maven-enforcer-plugin` nel `pom.xml` |
| rnf-21 | logica del registro in uno smart contract EVM | test di `begrape-ledger/test` | — |
| rnf-22 | Grype come processo esterno | `GrypeScannerTest` | `GrypeScanner` usa `ProcessBuilder` |
| rnf-25 | solo rete EVM locale | `Web3jRegistryClientTest`, `test_rnf_25_scriptsRejectNonLocalNetworks` | — |
| rnf-26 | SBOM in un formato leggibile da macchina | `SbomTest` | CycloneDX 1.7 in JSON |
| rnf-28 | nessun dato personale sulla blockchain | — | dei soggetti il contratto conserva solo l'indirizzo dell'account; il resto sono purl, licenze, hash, riferimenti alle SBOM, id delle vulnerabilità, gravità e date |
| rnf-29 | nessun nome o e-mail nella SBOM | `SbomTest`, `SbomGeneratorTest` | — |
| rnf-30 | componenti vulnerabili solo in progetti di test | — | log4j-core 2.14.1 è dichiarato solo in `examples/vulnerable-log4j` e `src/it/log4j-vulnerable`, entrambi con `maven.deploy.skip` e `maven.install.skip` |
| rnf-31 | demone senza chiavi private | `DaemonConfigurationTest`, `DaemonTest`, `DaemonAnvilTest` | — |
| rnf-32 | Grype 0.115.0 o successivo, JDK 21 | `GrypeScannerTest`, `GrypeOutputReaderTest`, `RealGrypeScannerTest` | la CI usa JDK 21 e Grype 0.122.1 |
| rnf-33 | contratto non aggiornabile | `test_rf_11_03_hashUnchangedAfterReregistration` | in `begrape-ledger/src` non ci sono proxy, `delegatecall` o `selfdestruct` |
| rnf-34 | misura del gas su 10, 50, 100 e 200 componenti | `test_rnf_34_gasBenchmarks` | risultati in [`gas/misure.md`](gas/misure.md) |
