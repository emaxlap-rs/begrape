# BeGrape — BC-SBOM + Grype

Un sistema decentralizzato per la gestione delle Software Bill Of Materials (SBOM) basato su blockchain, implementato come libreria Java, plugin Maven e demone di notifica.
Primo prototipo dell'architettura [BC-SBOM](https://doi.org/10.23919/ICACT63878.2025.10936765).

Progetto d'esame di Ingegneria del Software, Politecnico di Bari: Balducci, de Vincenzo, Ferrazzano, Iunco, Lapenna. Licenza Apache-2.0.

| Parte | Cartella | Cosa fa |
|---|---|---|
| Registro | `src/smart-contract/` | contratto `BeGrapeLedger` (Solidity 0.8.28, OpenZeppelin AccessControl): grafo globale delle dipendenze per purl, hash e riferimento della SBOM, segnalazioni con propagazione transitiva on-chain (`Alert`) |
| Libreria | `begrape-core/` | registrazione (ordine topologico, lotti), interrogazione e stato di sicurezza, segnalazione e ritiro, sottoscrizione agli alert, verifica di integrità, riscansione, ruoli |
| Plugin | `begrape-maven-plugin/` | goal `verifica` nella fase `verify`: SBOM CycloneDX 1.7, Grype, registro, soglia, registrazione e segnalazione; goal `riscansiona` |
| Demone | `begrape-daemon/` | ascolta gli `Alert` e li inoltra su log JSON o webhook; nessuna chiave privata |

Funziona **solo su una rete locale Anvil** (chainId 31337): la libreria rifiuta qualsiasi altra rete.

> Il sistema supporta l'inventario dei componenti e il monitoraggio delle vulnerabilità richiesti dal Cyber Resilience Act, ma da solo non ne garantisce la conformità.

## Requisiti software

- JDK 21 o successivo, Maven 3.9 o successivo
- Foundry (forge, cast, anvil) 1.10.x
- Grype 0.115.0 o successivo
- IPFS Kubo (API HTTP su `:5001`), oppure Docker

In alternativa basta **Docker** (vedi sotto).

### Installazione su Arch Linux

```bash
sudo pacman -S jdk21-openjdk maven docker docker-compose
curl -L https://foundry.paradigm.xyz | bash && foundryup
yay -S grype-bin            # oppure: curl -sSfL https://get.anchore.io/grype | sudo sh -s -- -b /usr/local/bin
grype version               # deve essere ≥ 0.115.0
grype db update
docker run -d --name ipfs -p 127.0.0.1:5001:5001 -p 127.0.0.1:8080:8080 ipfs/kubo:v0.43.2
```

## Build e test in locale

```bash
cd src/smart-contract && forge build && forge test && cd ../..   # contratto (37 test)
mvn -B verify                                                    # libreria, plugin, demone + soglie JaCoCo
mvn -B verify -Pit                                               # integrazione: Anvil, Grype, IPFS
cd src/smart-contract && forge coverage --report summary --no-match-contract GasBenchmark
```

I test di integrazione usano il nodo indicato da `BEGRAPE_URL_NODO` se impostata, altrimenti avviano `anvil` su una porta libera. Gli IT del plugin (maven-invoker) richiedono un registro all'indirizzo predefinito: avviare `anvil` ed eseguire il deploy (vedi «Registro locale»).

## Esecuzione con solo Docker

Da un clone pulito, senza JDK, Maven, Foundry o Grype sulla macchina:

| Comando | Cosa fa |
|---|---|
| `docker/esegui.sh immagini` | build di `begrape-sviluppo` e `begrape-demone` |
| `docker/esegui.sh grype-db` | aggiorna la base dati di Grype nella cache |
| `docker/esegui.sh test` | `forge build && forge test`, poi `mvn -B clean verify` |
| `docker/esegui.sh it` | avvia Anvil e IPFS, deploy del registro, `mvn -B verify -Pit` |
| `docker/esegui.sh copertura` | `forge coverage` e report JaCoCo |
| `docker/esegui.sh gas` | benchmark del gas, scrive `docs/gas/` |
| `docker/esegui.sh demo` | avvia i servizi ed esegue `demo/demo.sh` |
| `docker/esegui.sh demone` | avvia Anvil e il demone in container |
| `docker/esegui.sh ferma` | `docker compose down` |

I container girano con l'utente della macchina; dipendenze Maven, base dati di Grype e compilatori solc restano in `.docker-cache/`. Le immagini non vanno pubblicate su nessun registro.

## Registro locale

```bash
anvil                                         # stampa account e chiavi di prova
cd src/smart-contract
forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast --private-key "$BEGRAPE_CHIAVE_ADMIN"
BEGRAPE_INDIRIZZO_REGISTRO=0x5FbDB2315678afecb367f032d93F642f64180aa3 \
BEGRAPE_REGISTRANTE=<account 1> BEGRAPE_SEGNALATORE=<account 2> \
forge script script/ConcediRuoli.s.sol --rpc-url http://127.0.0.1:8545 --broadcast --private-key "$BEGRAPE_CHIAVE_ADMIN"
rm -rf broadcast
```

Su un Anvil appena avviato il registro finisce a `0x5FbDB2315678afecb367f032d93F642f64180aa3`, valore predefinito di plugin, libreria e demone. Le chiavi si copiano dall'output di `anvil` in variabili d'ambiente: **mai in un file del repository**.

## Plugin Maven

```bash
mvn -B install      # installa libreria e plugin nel repository locale
```

Dichiarazione nel `pom.xml` del progetto: poi basta `mvn verify`.

```xml
<plugin>
  <groupId>it.team34.begrape</groupId>
  <artifactId>begrape-maven-plugin</artifactId>
  <version>1.0.0</version>
  <executions>
    <execution>
      <goals><goal>verifica</goal></goals>
    </execution>
  </executions>
</plugin>
```

Il goal scrive la SBOM in `target/begrape/bom.json`, la analizza con Grype, interroga il registro e fa fallire la build se trova una vulnerabilità (dello scanner o del registro, anche ereditata da una dipendenza) con gravità ≥ soglia. Il report nel log riporta versione e data della base dati di Grype, ogni vulnerabilità con origine e percorso, i componenti non analizzati e quelli non registrati.

| Parametro (`-D`) | Variabile d'ambiente | Predefinito |
|---|---|---|
| `begrape.soglia` | — | `high` (`low`, `medium`, `high`, `critical`) |
| `begrape.urlNodo` | `BEGRAPE_URL_NODO` | `http://127.0.0.1:8545` |
| `begrape.indirizzoRegistro` | `BEGRAPE_INDIRIZZO_REGISTRO` | `0x5FbDB2315678afecb367f032d93F642f64180aa3` |
| `begrape.falliSeRegistroIrraggiungibile` | — | `true` |
| `begrape.percorsoGrype` | `BEGRAPE_PERCORSO_GRYPE` | `grype` |
| `begrape.urlIpfs` | `BEGRAPE_URL_IPFS` | `http://127.0.0.1:5001` (`file:///percorso` per un archivio su disco) |
| `begrape.timeoutSecondi` | — | `30` |
| `begrape.fileChiaveRegistrante` | `BEGRAPE_CHIAVE_REGISTRANTE` | — |
| `begrape.fileChiaveSegnalatore` | `BEGRAPE_CHIAVE_SEGNALATORE` | — |

Il parametro prevale sulla variabile d'ambiente. **Chiavi**: solo da variabile d'ambiente o da file **fuori** dalla cartella del progetto; non compaiono mai in log o report. Senza chiavi il plugin legge, analizza e decide senza inviare transazioni. Con la chiave del registrante registra le dipendenze e, se la build passa e la versione non è SNAPSHOT, il progetto con hash e riferimento della SBOM su IPFS. Con la chiave del segnalatore segnala al registro le vulnerabilità trovate da Grype.

```bash
BEGRAPE_CHIAVE_REGISTRANTE=0x... BEGRAPE_CHIAVE_SEGNALATORE=0x... mvn verify
```

### Riscansione periodica (cron)

Rianalizza con Grype tutti i componenti registrati e segnala le vulnerabilità nuove; non serve un progetto:

```cron
0 3 * * * BEGRAPE_CHIAVE_SEGNALATORE=... mvn -B -q it.team34.begrape:begrape-maven-plugin:1.0.0:riscansiona
```

## Libreria

```java
try (BeGrape bg = BeGrape.builder()
        .urlNodo("http://127.0.0.1:8545")
        .indirizzoRegistro("0x5FbDB2315678afecb367f032d93F642f64180aa3")
        .credenziali(Optional.of(chiave))     // Optional.empty() → solo letture
        .archivio(new ArchivioIpfs(URI.create("http://127.0.0.1:5001"), Duration.ofSeconds(30)))
        .scanner(new ScannerGrype(Path.of("grype"), Duration.ofSeconds(120)))
        .build()) {
    StatoSicurezza s = bg.statoSicurezza("pkg:maven/org.example/app@1.0.0?type=jar");
}
```

Nessuna dipendenza da Maven. Una piccola riga di comando è inclusa:

```bash
java -cp begrape-daemon/target/begrape-daemon.jar it.team34.begrape.cli.StrumentoBeGrape stato|verifica <purl>
BEGRAPE_CHIAVE_SEGNALATORE=0x... java -cp ... StrumentoBeGrape segnala <purl> <id> <gravità> | ritira <purl> <id>
```

## Demone di notifica

```bash
java -jar begrape-daemon/target/begrape-daemon.jar --config begrape-daemon/demone.properties
```

`demone.properties`: `urlNodo`, `indirizzoRegistro`, `purl.osservati` (separati da virgola), `canale=log|webhook`, `webhook.url` (ntfy, Slack, Discord), `log.file`, `timeoutSecondi`. Il demone non usa chiavi private e rifiuta di partire se il file ne contiene una. In Docker: `docker/esegui.sh demone` (file scelto con `BEGRAPE_CONFIG_DEMONE`).

## Demo

```bash
demo/demo.sh                 # in locale: avvia Anvil e IPFS da solo
docker/esegui.sh demo        # con solo Docker
```

Passi: deploy e ruoli; registrazione della catena `livello-d ← livello-c ← livello-b ← app-a`; demone in ascolto; segnalazione su `livello-d` e un alert per ciascuno dei 4 componenti; build di `app-a` che fallisce con il percorso `app-a → livello-b → livello-c → livello-d`; ritiro e build che passa; verifica di integrità `CONFORME` e poi `NON_CONFORME` dopo l'alterazione di un byte; build di `examples/vulnerabile-log4j` che fallisce con CVE-2021-44228 critical. A ogni passo lo script stampa atteso e ottenuto ed esce con codice ≠ 0 al primo scostamento. I log sono in `demo/out/`.

I progetti in `examples/` contengono componenti vulnerabili di proposito: sono solo per prove locali e non vanno mai pubblicati.

## Rigenerare il wrapper Java del contratto

Il wrapper web3j è committato, così la build Java non richiede Foundry. Dopo una modifica al contratto:

```bash
src/smart-contract/script/genera-wrapper.sh
```

## Documentazione

- `docs/note-implementazione.md`: scelte, modifiche al contratto, limiti, scelte imposte dalla EVM, nomi da allineare nei diagrammi UML, misure.
- `docs/tracciabilita.md`: requisito → codice → test.
- `docs/gas/misure.md`: misure del gas.

## Riferimenti

A. Song, E. Seo and H. Kim, "BC-SBOM: Blockchain-based SBOM Management System," 2025 27th International Conference on Advanced Communications Technology (ICACT), Pyeong Chang, Korea, Republic of, 2025, pp. 169-174, doi: 10.23919/ICACT63878.2025.10936765.
