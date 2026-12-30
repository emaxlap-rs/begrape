<img src="docs/images/BeGrape_Icon.svg" alt="Icona di BeGrape" width="160">

# BeGrape
Un sistema decentralizzato per la gestione delle Software Bill Of Materials (SBOM) basato su blockchain implementato come libreria per Java.
Ispirato da [BC-SBOM](https://doi.org/10.23919/ICACT63878.2025.10936765).

Il sistema supporta l'inventario dei componenti e il monitoraggio delle vulnerabilità richiesti dal Cyber Resilience Act, ma da solo non ne garantisce la conformità.

Per iniziare basta l'[installazione](#installazione). Il [Cookbook](#cookbook) spiega passo per passo ogni operazione.

# Installazione
**Prerequisiti**:
Servono JDK 21 e Maven 3.9 (o successivi) per libreria, plugin e demone installato come jar, e Docker con il plugin Compose per i servizi e per il demone in container.

| Pacchetto | Richiede |
|---|---|
| **Libreria** | JDK 21 e Maven 3.9 (o successivi) |
| **Plugin Maven** | JDK 21 e Maven 3.9 (o successivi) |
| **Demone di notifica** | JDK 21 e Maven 3.9 (o successivi) se installato come `.jar`, altrimenti Docker con il plugin Compose |
| **Servizi locali** | Docker con il plugin Compose |

> L'installazione del plugin comprende quella della libreria.

Su Arch Linux i prerequisiti si installano così:

```bash
sudo pacman -S jdk21-openjdk maven docker docker-compose
sudo systemctl enable --now docker
```

Per usare Docker senza `sudo`, come fanno gli script, l'utente deve appartenere al gruppo `docker`: eseguire `sudo usermod -aG docker "$USER"`, poi uscire dalla sessione e rientrare.

Poi, su qualsiasi distribuzione:

```bash
git clone https://github.com/emaxlap-rs/begrape.git
begrape/install.sh
```

Lo script chiede quali pacchetti installare (per esempio `2 4`, oppure `tutti`):

1. **Libreria**: `begrape-core` nel repository locale di Maven.
2. **Plugin Maven**: comprende la libreria. Se manca Grype, lo script propone di installarlo in `~/.local/bin`.
3. **Demone di notifica**: come immagine Docker oppure come jar, con il comando `begrape-daemon`.
4. **Servizi locali**: il registro su Anvil e IPFS, in Docker.

![Installazione di tutti i pacchetti con install.sh](docs/videos/install.gif)

Con il plugin (2) e i servizi (4) basta aggiungere questo blocco a `<build><plugins>` nel `pom.xml` del proprio progetto ed eseguire `mvn verify`:

```xml
<plugin>
    <groupId>it.team34.begrape</groupId>
    <artifactId>begrape-maven-plugin</artifactId>
    <version>1.0.0</version>
    <executions>
        <execution>
            <goals><goal>verify</goal></goals>
        </execution>
    </executions>
</plugin>
```

Prima della prima verifica conviene scaricare la base dati delle vulnerabilità con `grype db update`. Il plugin parte in sola lettura: per registrare componenti e segnalare vulnerabilità serve un [account con il ruolo adatto](#account-e-ruoli).

## Installazione senza domande
Le risposte si possono passare in anticipo, una per riga: i pacchetti, il metodo per il demone (`1` Docker, `2` jar; solo con il pacchetto 3) e `s` per installare Grype (solo con il pacchetto 2, se manca).

```bash
printf '2 4\ns\n' | begrape/install.sh      # plugin e servizi
printf 'tutti\n2\ns\n' | begrape/install.sh # tutto, con il demone come jar
```

## Aggiornamento
1. Scaricare la nuova versione: `git -C begrape pull`
2. Rilanciare `begrape/install.sh` e scegliere gli stessi pacchetti. Il registro e le SBOM restano al loro posto.

## Disinstallazione
```bash
begrape/uninstall.sh
```

Lo script chiede quali pacchetti rimuovere e chiede conferma prima di eliminare i dati. Non tocca ciò che può servire ad altri progetti, come le immagini Docker di terze parti, ma alla fine indica come eliminarle.

Per rimuovere i servizi, Docker deve essere attivo. Se qualcosa non si può rimuovere o verificare, lo script lo elenca e termina con un codice diverso da 0. La cartella del clone va conservata finché ci sono i servizi o il demone in Docker, perché contiene gli script per gestirli.

# Cookbook

| Obiettivo | Ricette |
|---|---|
| Gestire i servizi | [avviare, fermare, azzerare](#servizi-locali) · [usare un altro registro](#usare-un-altro-registro) |
| Gestire gli account | [creare un account e gestire i ruoli](#account-e-ruoli) · [dare due ruoli allo stesso account](#dare-due-ruoli-allo-stesso-account) · [sostituire una chiave](#sostituire-una-chiave-persa-o-rubata) |
| Controllare un progetto | [a ogni build](#controllare-il-progetto-a-ogni-build) · [senza modificare il POM](#controllare-un-progetto-senza-modificare-il-pom) · [cambiare soglia e altre opzioni](#cambiare-il-comportamento-del-controllo) · [ottenere la SBOM](#ottenere-la-sbom) · [aggiornare la base dati di Grype](#aggiornare-la-base-dati-di-grype) |
| Registrare | [progetto e dipendenze](#registrare-il-progetto-e-le-dipendenze) · [passare la chiave senza file](#passare-la-chiave-senza-file) · [archiviare le SBOM in una cartella](#archiviare-le-sbom-in-una-cartella) · [scaricare una SBOM da IPFS](#scaricare-una-sbom-da-ipfs) |
| Segnalare vulnerabilità | [durante la build](#segnalare-durante-la-build) · [riscansionare il registro](#riscansionare-tutto-il-registro) · [ogni notte](#riscansionare-ogni-notte) · [a mano](#segnalare-o-ritirare-a-mano) |
| Interrogare il registro | [stato di sicurezza e integrità](#interrogare-il-registro) |
| Ricevere notifiche | [avviare il demone](#avviare-il-demone) · [Slack, Discord o ntfy](#ricevere-gli-alert-su-slack-discord-o-ntfy) · [su file](#salvare-gli-alert-in-un-file) · [altre proprietà](#altre-proprietà-del-demone) |
| Programmare con BeGrape | [usare la libreria Java](#usare-la-libreria-java) |
| Provare e sviluppare | [demo ed esempi](#provare-begrape) · [test e strumenti](#sviluppare-begrape) · [registro senza Docker](#usare-il-registro-senza-docker) |
| Consultare | [parametri Maven e variabili d'ambiente](#parametri-e-variabili-dambiente) |

Nelle ricette:

- i comandi `docker/...` si lanciano dalla cartella del clone, quelli `mvn` dalla cartella del progetto da controllare;
- le parole in MAIUSCOLO vanno sostituite. `FILE` è il percorso della chiave stampato da `docker/create-account.sh`;
- `PURL` è l'identificativo di un componente Maven, `pkg:maven/GRUPPO/ARTEFATTO@VERSIONE?type=jar`. Il report del plugin lo mostra già pronto da copiare. Va scritto tra apici singoli;
- `begrape` è la riga di comando, contenuta nel jar del demone (pacchetto 3, metodo 2). Per averla si aggiunge questa riga a `~/.bashrc` e si riapre il terminale:

```bash
alias begrape='java -cp ~/.local/share/begrape/begrape-daemon.jar it.team34.begrape.cli.BeGrapeCli'
```

## Servizi locali
Dopo un riavvio del PC i servizi ripartono insieme a Docker, a meno che siano stati fermati.

| Comando | Effetto |
|---|---|
| `docker/run.sh start` | avvia registro e IPFS; se la catena è vuota, distribuisce il registro |
| `docker/run.sh status` | mostra lo stato dei container |
| `docker/run.sh stop` | ferma i servizi e conserva i dati |
| `docker/run.sh reset` | ferma i servizi ed **elimina per sempre** registro e SBOM |

### Usare un altro registro
Plugin, riga di comando e demone come jar leggono queste variabili; quelle non impostate valgono come i servizi locali.

```bash
export BEGRAPE_NODE_URL=http://HOST:8545
export BEGRAPE_REGISTRY_ADDRESS=INDIRIZZO_DEL_REGISTRO
export BEGRAPE_IPFS_URL=http://HOST:5001
```

Il nodo deve essere un Anvil con chainId 31337: sulle altre reti BeGrape si rifiuta di operare. Prima di tornare a usare gli script di `docker/` conviene eseguire `unset BEGRAPE_REGISTRY_ADDRESS`, perché la leggono anche loro.

## Account e ruoli
Chi registra componenti deve avere il ruolo di registrante (`registrant`), chi segnala vulnerabilità quello di segnalatore (`reporter`). Con i servizi attivi, questo comando crea un account pronto all'uso:

```bash
docker/create-account.sh registrant UTENTEPROVA
```

La chiave privata viene salvata in `~/.config/begrape`, in un file con il nome e l'indirizzo dell'account. Alla fine lo script stampa l'opzione da passare a `mvn verify`.

![Creazione di un account registrante con create-account.sh](docs/videos/create-account.gif)

| Comando | Effetto |
|---|---|
| `docker/create-account.sh registrant\|reporter NOME` | crea un account, gli dà 10 ETH di prova e gli concede il ruolo |
| `docker/fund-account.sh INDIRIZZO [ETH]` | trasferisce ETH di prova all'account, 10 se non si indica la quantità |
| `docker/grant-role.sh registrant\|reporter INDIRIZZO` | concede il ruolo a un account esistente |
| `docker/revoke-role.sh registrant\|reporter INDIRIZZO` | revoca il ruolo; le operazioni già eseguite restano nel registro |
| `docker/list-roles.sh` | elenca gli account che hanno ciascun ruolo |

Questi script agiscono come amministratore del registro, cioè l'account 0 di Anvil. La sua chiave è pubblica: valgono solo per la rete locale. Dopo `docker/run.sh reset` gli account perdono fondi e ruoli, ma con la stessa chiave si riabilitano con `fund-account.sh` e `grant-role.sh`.

### Dare due ruoli allo stesso account
1. Creare l'account con il primo ruolo: `docker/create-account.sh registrant NOME`
2. Concedere il secondo all'indirizzo stampato: `docker/grant-role.sh reporter INDIRIZZO`

### Sostituire una chiave persa o rubata
1. Trovare l'indirizzo dell'account: `docker/list-roles.sh`
2. Togliergli il ruolo: `docker/revoke-role.sh registrant INDIRIZZO`
3. Creare un nuovo account, con un altro nome: `docker/create-account.sh registrant NUOVO_NOME`

## Controllare un progetto
### Controllare il progetto a ogni build
1. Aggiungere al `pom.xml` il blocco mostrato in [Installazione](#installazione).
2. Eseguire `mvn verify`.

La build fallisce se il progetto o una dipendenza ha una vulnerabilità di gravità `high` o superiore. Nel report `origine=scanner` indica che l'ha trovata Grype, `origine=registro` che è stata segnalata nel registro. Senza Grype si usano solo i dati del registro.

**Video**: [una build che fallisce per le vulnerabilità di Log4j 2.14.0](docs/videos/failed-build.mp4).

### Controllare un progetto senza modificare il POM
```bash
mvn it.team34.begrape:begrape-maven-plugin:1.0.0:verify
```

Accetta le stesse opzioni di `mvn verify`.

### Cambiare il comportamento del controllo

| Obiettivo | Opzione da aggiungere a `mvn verify` |
|---|---|
| cambiare la gravità che fa fallire la build | `-Dbegrape.threshold=critical` (oppure `low`, `medium`, `high`) |
| proseguire anche se il registro non è attivo | `-Dbegrape.failIfRegistryUnreachable=false` |
| indicare dove si trova Grype | `-Dbegrape.grypePath=/percorso/di/grype` |
| concedere più tempo a registro, IPFS e Grype | `-Dbegrape.timeoutSeconds=300` |

Per rendere permanente un'opzione la si scrive nel `pom.xml`; da riga di comando si può ancora cambiare:

```xml
<properties>
    <begrape.threshold>critical</begrape.threshold>
</properties>
```

### Ottenere la SBOM
Dopo ogni controllo, anche se la build fallisce, la SBOM in formato CycloneDX 1.7 è in `target/begrape/bom.json`.

### Aggiornare la base dati di Grype
```bash
grype db update
grype db status
```

Grype rifiuta una base dati troppo vecchia: se la build fallisce per questo motivo, basta aggiornarla.

## Registrare componenti e SBOM
### Registrare il progetto e le dipendenze
1. Creare un account, una volta sola: `docker/create-account.sh registrant NOME`
2. Nel progetto, eseguire `mvn verify -Dbegrape.registrantKeyFile=FILE`

Le dipendenze vengono registrate sempre, il progetto solo se la build riesce. Le versioni SNAPSHOT sono escluse. Una versione già registrata non si può modificare: per registrare una nuova SBOM occorre cambiare la versione del progetto.

Il file della chiave deve stare fuori dalla cartella del progetto, altrimenti il plugin lo rifiuta.

### Passare la chiave senza file
Per una pipeline, che di solito conserva i segreti in variabili d'ambiente:

```bash
export BEGRAPE_REGISTRANT_KEY="$(cat FILE)"
mvn verify
```

Per il segnalatore la variabile è `BEGRAPE_REPORTER_KEY`.

### Archiviare le SBOM in una cartella
Se non si vuole usare IPFS basta indicare una cartella, che viene creata se manca:

```bash
mvn verify -Dbegrape.registrantKeyFile=FILE -Dbegrape.ipfsUrl=file:///percorso/archivio
```

Per [verificarne l'integrità](#interrogare-il-registro) serve lo stesso valore in `BEGRAPE_IPFS_URL`.

### Scaricare una SBOM da IPFS
1. Copiare il CID dal log della registrazione: `registrato con SBOM ipfs://CID`
2. Scaricare il file: `curl -o bom.json http://127.0.0.1:8080/ipfs/CID`

## Segnalare vulnerabilità
Serve un account segnalatore: `docker/create-account.sh reporter NOME`. Si possono segnalare solo componenti già registrati; la segnalazione vale anche per tutti quelli che ne dipendono.

### Segnalare durante la build
```bash
mvn verify -Dbegrape.reporterKeyFile=FILE
```

Il plugin segnala ciò che Grype trova. Aggiungendo anche `-Dbegrape.registrantKeyFile=FILE_REGISTRANTE` la stessa build prima registra i componenti e poi li segnala.

### Riscansionare tutto il registro
Cerca vulnerabilità nuove in tutti i componenti registrati. Si può lanciare da qualsiasi cartella:

```bash
grype db update
mvn it.team34.begrape:begrape-maven-plugin:1.0.0:rescan -Dbegrape.reporterKeyFile=FILE
```

### Riscansionare ogni notte
Aprire il crontab con `crontab -e` e aggiungere questa riga, qui per le 3:00:

```
0 3 * * * $HOME/.local/bin/grype db update && mvn -B -q it.team34.begrape:begrape-maven-plugin:1.0.0:rescan -Dbegrape.grypePath=$HOME/.local/bin/grype -Dbegrape.reporterKeyFile=FILE
```

Se cron non trova Java, aggiungere prima una riga `JAVA_HOME=/percorso/del/jdk`.

### Segnalare o ritirare a mano
```bash
export BEGRAPE_REPORTER_KEY="$(cat FILE)"
begrape report 'PURL' CVE-2021-44228 critical
begrape withdraw 'PURL' CVE-2021-44228
unset BEGRAPE_REPORTER_KEY
```

La gravità può essere `low`, `medium`, `high` o `critical`. Solo chi ha fatto una segnalazione può ritirarla. Una segnalazione ritirata resta visibile ma non fa più fallire le build; build e riscansione non la ripetono, a mano invece si può rifare.

**Video**: [una segnalazione a mano, con l'alert del demone su Discord e la build che poi fallisce](docs/videos/report.mp4).

## Interrogare il registro
Non serve alcun account.

| Comando | Risultato | Significato |
|---|---|---|
| `begrape status 'PURL'` | `INTEGRO` | nessuna vulnerabilità attiva |
| | `VULNERABILE` | ha una vulnerabilità propria |
| | `COLPITO` | la vulnerabilità è in una sua dipendenza; viene mostrato il percorso |
| | `NON_REGISTRATO` | il componente non è nel registro |
| `begrape verify 'PURL'` | `CONFORME` | la SBOM archiviata è quella registrata |
| | `NON_CONFORME` | la SBOM archiviata è stata alterata |
| | `NON_VERIFICABILE` | non registrato, senza SBOM propria (come le dipendenze) o archivio non raggiungibile |

Negli script il risultato è la prima parola dell'output. Il codice d'uscita dice solo se il comando è stato eseguito: `0` sì, `1` no, `64` argomenti errati.

## Ricevere notifiche
Il demone avvisa quando viene segnalata una vulnerabilità su un componente osservato o su una sua dipendenza. Riceve solo le segnalazioni fatte mentre è attivo.

### Avviare il demone
1. Creare un file, per esempio `~/daemon.properties`, con i componenti da osservare separati da virgole:

   ```properties
   purl.watched=PURL_1,PURL_2
   channel=log
   ```

2. Avviarlo nel modo scelto durante l'installazione. `Ctrl+C` lo ferma.

   ```bash
   begrape-daemon --config ~/daemon.properties                           # jar
   BEGRAPE_DAEMON_CONFIG="$HOME/daemon.properties" docker/run.sh daemon  # Docker
   ```

Gli alert compaiono nel terminale, uno per riga in formato JSON. Il file non deve contenere chiavi private: il demone non ne usa e, se ne trova una, non parte.

### Ricevere gli alert su Slack, Discord o ntfy
Creare un webhook nel servizio scelto, scriverne l'indirizzo nel file di configurazione al posto di `channel=log` e riavviare il demone:

```properties
channel=webhook
webhook.url=https://ntfy.sh/ARGOMENTO
```

### Salvare gli alert in un file
Con il demone come jar, aggiungere al file di configurazione:

```properties
log.file=/percorso/alert.jsonl
```

In Docker il demone non può scrivere file: si salva il suo output con `docker/run.sh daemon | tee alert.log`.

### Altre proprietà del demone

| Proprietà | Predefinito | Significato |
|---|---|---|
| `nodeUrl` | `BEGRAPE_NODE_URL`, poi il nodo locale | nodo da ascoltare; in Docker non va indicato |
| `registryAddress` | `BEGRAPE_REGISTRY_ADDRESS`, poi il registro locale | indirizzo del registro |
| `timeoutSeconds` | `30` | attesa massima per il nodo |
| `webhook.timeoutSeconds` | `5` | attesa massima per ognuno dei 3 tentativi del webhook |

## Usare la libreria Java
1. Aggiungere la dipendenza al `pom.xml`:

   ```xml
   <dependency>
       <groupId>it.team34.begrape</groupId>
       <artifactId>begrape-core</artifactId>
       <version>1.0.0</version>
   </dependency>
   ```

2. Usare la classe `BeGrape`, per esempio per sapere chi dipende da un componente:

   ```java
   import it.team34.begrape.BeGrape;

   public class Esempio {
       public static void main(String[] args) {
           String purl = "pkg:maven/GRUPPO/ARTEFATTO@VERSIONE?type=jar";
           try (BeGrape beGrape = BeGrape.builder().nodeUrl("http://127.0.0.1:8545").build()) {
               System.out.println(beGrape.securityStatus(purl).status());
               System.out.println(beGrape.transitiveDependents(purl));
           }
       }
   }
   ```

La libreria non legge le variabili d'ambiente: nodo, registro, archivio, Grype e chiave si indicano nel builder. La stessa classe permette anche di leggere un componente e le sue dipendenze (`component`, `directDependencies`, `transitiveDependencies`, `directDependents`), registrare (`register`, `registerSbom`), segnalare (`report`, `withdraw`, `rescan`), ricevere alert (`subscribe`), verificare l'integrità (`verifyIntegrity`) e gestire i ruoli (`grantRole`, `revokeRole`).

## Provare BeGrape
I comandi si lanciano dalla cartella del clone.

| Comando | Effetto |
|---|---|
| `docker/run.sh demo` | mostra in nove passi registrazione, segnalazione, alert, ritiro e verifica. Serve solo Docker |
| `demo/demo.sh` | la stessa demo senza container: servono JDK, Maven, Foundry, Grype e Kubo (oppure Docker, solo per IPFS) |
| `mvn verify -f examples/vulnerable-log4j/pom.xml` | build che fallisce per Log4Shell. Servono il plugin e i servizi |
| `mvn verify -f examples/vulnerable-log4j/pom.xml -Dlog4j.version=2.17.1` | la stessa build, corretta: riesce |

La demo usa servizi temporanei e non tocca quelli già attivi.

## Sviluppare BeGrape
I comandi si lanciano dalla cartella del clone. Quelli `docker/run.sh` richiedono solo Docker.

| Comando | Effetto |
|---|---|
| `docker/run.sh images` | ricostruisce le immagini di sviluppo e del demone |
| `docker/run.sh grype-db` | scarica la base dati di Grype per l'immagine di sviluppo; va eseguito prima di `it` |
| `docker/run.sh test` | esegue i test del contratto e di Java |
| `docker/run.sh it` | esegue i test di Java, compresi quelli di integrazione, su servizi temporanei |
| `docker/run.sh coverage` | misura la copertura dei test |
| `docker/run.sh gas` | misura il gas e aggiorna `docs/gas` |
| `mvn clean verify` | esegue i test di Java senza Docker; quelli che richiedono Anvil vengono saltati se manca |
| `BEGRAPE_REQUIRE_ANVIL=true mvn clean verify` | come sopra, ma senza Anvil i test falliscono |
| `mvn clean verify -Djacoco.threshold=0.7` | cambia la copertura minima, che è 0.8 |
| `mvn install -DskipTests -Djacoco.skip=true` | compila e installa senza eseguire i test |
| `mvn verify -Pit` | test di integrazione senza Docker: usa Grype e i servizi indicati dalle variabili `BEGRAPE_*`, oppure quelli locali |
| `begrape-ledger/script/generate-wrapper.sh` | rigenera la classe Java del contratto dopo averlo modificato. Richiede Foundry |

### Usare il registro senza Docker
Serve [Foundry](https://book.getfoundry.sh/). Le SBOM si possono [archiviare in una cartella](#archiviare-le-sbom-in-una-cartella).

1. Fermare gli eventuali servizi in Docker, che usano la stessa porta: `docker/run.sh stop`
2. Avviare il nodo e lasciare aperto il terminale. All'avvio Anvil mostra i suoi account di prova, già dotati di fondi, con le relative chiavi.

   ```bash
   anvil --chain-id 31337 --state ~/begrape-chain.json
   ```

3. In un altro terminale, distribuire il registro con la chiave dell'account 0, che ne diventa amministratore. Va fatto solo la prima volta.

   ```bash
   cd begrape-ledger
   export BEGRAPE_ADMIN_KEY=CHIAVE_ACCOUNT_0
   forge script script/Deploy.s.sol --rpc-url http://127.0.0.1:8545 --broadcast --private-key "$BEGRAPE_ADMIN_KEY"
   ```

4. Concedere i ruoli a due account, oppure due volte allo stesso:

   ```bash
   export BEGRAPE_REGISTRY_ADDRESS=0x5FbDB2315678afecb367f032d93F642f64180aa3
   export BEGRAPE_REGISTRANT=INDIRIZZO_1 BEGRAPE_REPORTER=INDIRIZZO_2
   forge script script/GrantRoles.s.sol --rpc-url http://127.0.0.1:8545 --broadcast --private-key "$BEGRAPE_ADMIN_KEY"
   ```

## Parametri e variabili d'ambiente
Se lo stesso valore è indicato in più punti, vale il primo di questi: `<configuration>` del plugin nel `pom.xml`, opzione `-D`, `<properties>` nel `pom.xml`, variabile d'ambiente, valore predefinito.

| Parametro Maven | Variabile d'ambiente | Predefinito | Significato |
|---|---|---|---|
| `begrape.nodeUrl` | `BEGRAPE_NODE_URL` | `http://127.0.0.1:8545` | nodo del registro |
| `begrape.registryAddress` | `BEGRAPE_REGISTRY_ADDRESS` | `0x5FbDB2315678afecb367f032d93F642f64180aa3` | indirizzo del registro |
| `begrape.ipfsUrl` | `BEGRAPE_IPFS_URL` | `http://127.0.0.1:5001` | archivio delle SBOM: IPFS oppure `file:///cartella` |
| `begrape.grypePath` | `BEGRAPE_GRYPE_PATH` | `grype` | comando di Grype, versione 0.115.0 o successiva |
| `begrape.registrantKeyFile` | `BEGRAPE_REGISTRANT_KEY` | nessuno | chiave del registrante: il parametro è un file, la variabile è la chiave |
| `begrape.reporterKeyFile` | `BEGRAPE_REPORTER_KEY` | nessuno | chiave del segnalatore, come sopra |
| `begrape.threshold` | | `high` | gravità che fa fallire la build |
| `begrape.failIfRegistryUnreachable` | | `true` | fa fallire la build se registro o archivio non rispondono |
| `begrape.timeoutSeconds` | | `30` | attesa massima in secondi; la scansione ne ha sempre almeno 120 |

`rescan` usa solo `nodeUrl`, `registryAddress`, `grypePath`, `reporterKeyFile` e `timeoutSeconds`. Il comando `begrape` legge `BEGRAPE_NODE_URL`, `BEGRAPE_REGISTRY_ADDRESS`, `BEGRAPE_IPFS_URL` (solo `verify`) e `BEGRAPE_REPORTER_KEY` (solo `report` e `withdraw`).

| Altra variabile | Usata da | Significato |
|---|---|---|
| `BEGRAPE_DAEMON_CONFIG` | `docker/run.sh daemon` | percorso assoluto del file di configurazione del demone |
| `BEGRAPE_REGISTRY_ADDRESS` | script di `docker/` | registro da usare al posto di quello distribuito da `docker/run.sh start` |
| `BEGRAPE_REGISTRANT`, `BEGRAPE_REPORTER` | `GrantRoles.s.sol` | indirizzi a cui concedere i ruoli |
| `BEGRAPE_REQUIRE_ANVIL` | test di Java | con `true` i test che richiedono Anvil falliscono invece di essere saltati |

# Riferimenti
A. Song, E. Seo and H. Kim, "BC-SBOM: Blockchain-based SBOM Management System," 2025 27th International Conference on Advanced Communications Technology (ICACT), Pyeong Chang, Korea, Republic of, 2025, pp. 169-174, doi: 10.23919/ICACT63878.2025.10936765.
