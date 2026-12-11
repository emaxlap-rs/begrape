# CLAUDE.md — BeGrape

Istruzioni per Claude Code. Leggi tutto il file prima di toccare il codice.

## 0. Obiettivo della sessione: finire il progetto OGGI

- **Il progetto va completato in questa sessione.** Ignora durate, Gantt, milestone e budget della stima dei costi (669 h, consegna a fine dicembre): non sono vincoli per te. Non modificare i documenti di stima.
- Perimetro: **solo i requisiti Must** (61 funzionali, 23 non funzionali, elencati nella §11). Should, Could e Won't sono fuori, salvo dove un Must li rende gratuiti (indicato caso per caso).
- Lavora in autonomia: non fermarti a chiedere conferme. Quando una scelta non è coperta da questo file, prendi la più semplice coerente con i requisiti e annotala in `docs/note-implementazione.md`.
- Ordine di lavoro obbligato (§12): prima una fetta verticale funzionante (contratto → libreria → plugin), poi demone, riscansione, demo, misure del gas, copertura, documentazione. Se il tempo stringe, quello che è già fatto deve funzionare end-to-end.
- Dopo ogni passo: compila, esegui i test, fai commit. Non dichiarare finito niente che non hai visto passare.

## 1. Che cos'è BeGrape

Progetto d'esame di Ingegneria del Software (Politecnico di Bari, macrocategoria Cybersecurity), gruppo di 5 studenti: Balducci, de Vincenzo, Ferrazzano, Iunco, Lapenna. Nome: **BC-SBOM + Grype**.

È il primo prototipo dell'architettura **BC-SBOM** (Song, Seo, Kim, ICACT 2025), che il paper lascia come lavoro futuro:

1. **Registro su blockchain** (smart contract EVM): grafo globale delle dipendenze, un nodo per versione di componente identificata dal **purl**; sulla catena solo hash SHA-256 e riferimento della SBOM, il file sta fuori catena (IPFS).
2. **Libreria Java** con i tre servizi del paper: registrazione, interrogazione, alert (segnalazione + propagazione transitiva ai dipendenti), più verifica di integrità.
3. **Plugin Maven** nella fase `verify`: genera la SBOM CycloneDX 1.7, la analizza con **Grype** (processo esterno), legge il registro, fa fallire la build oltre una soglia di gravità, registra componenti e segnala le vulnerabilità trovate.
4. **Demone di notifica Java**: ascolta gli eventi `Alert` del contratto e li inoltra all'operatore. Non usa chiavi private.

Contributi da dimostrare: C1 propagazione transitiva on-chain; C2 segnalazioni automatiche da Grype + riscansione; C3 integrazione Maven con build che fallisce; C4 misura del gas; C5 documentazione delle scelte imposte dalla EVM.

Rete: **solo Anvil locale** (chainId 31337). Mai reti con valore reale.

## 2. Stato del repository: controlla prima di scrivere

Le attività di analisi, requisiti, pianificazione e UML sono concluse.

**Lo smart contract Solidity è già scritto dal gruppo e si trova in `src/smart-contract/`.** Non riscriverlo e non spostarlo: è il punto di partenza di tutto il resto. Il gruppo ci ha già misurato il gas di `registerBatch` (vedi §6.5). Il tuo lavoro sul contratto è leggerlo, verificarlo contro i requisiti, completare solo ciò che manca per i Must e aggiungere test, script e benchmark.

Prima di tutto:
1. `git log --oneline | head -50`, `git status`, struttura delle cartelle.
2. **Leggi per intero i file in `src/smart-contract/`**: nomi di funzioni, eventi, errori, struct, gestione dei ruoli, versione di Solidity, dipendenze (OpenZeppelin o ruoli scritti a mano), presenza di `foundry.toml`, test o script.
3. Confronta il contratto con l'interfaccia di riferimento della §5.2 e con i requisiti della §11. Scrivi in `docs/note-implementazione.md` una tabella «contratto esistente ↔ §5.2 ↔ requisito», con le differenze e cosa manca.
4. Cerca `pom.xml`, codice Java esistente, cartelle `docs/`. Se ci sono i sorgenti UML (`*.drawio`, `main.tex` dei diagrammi) o i PDF di requisiti/UML, leggili.

Regole di riconciliazione:
- **Il contratto in `src/smart-contract/` è la fonte di verità.** La §5 descrive ciò che il registro deve garantire; dove il contratto del gruppo lo fa con nomi o strutture diverse, **adatta la libreria Java al contratto**, non il contratto a questo file.
- Modifica il contratto **solo** se un requisito Must non è soddisfatto (lo dimostra un test che fallisce). Ogni modifica: minima, con test, motivata in `docs/note-implementazione.md`. Non cambiare nomi esistenti per estetica.
- **Codice esistente che compila e ha test verdi: tienilo.** Adatta questo file al codice, non il contrario.
- **Nomi del contratto già scritti dal gruppo hanno la precedenza** sui nomi proposti qui (`getComponent`, `getDependents`, `withdraw`, `grantRole`, `revokeRole`, `Alert`, `RoleGranted`, `RoleRevoked` sono proposte da allineare). Annota ogni differenza in `docs/note-implementazione.md` (sezione «Nomi da allineare nei diagrammi UML»).
- Nomi delle classi Java: usa quelli dei diagrammi UML se presenti nel repo; altrimenti quelli della §6, che riprendono i nomi già noti dei diagrammi (`VerificaMojo`, `ClientRegistro`, `ClientRegistroWeb3j`, `Scanner`, `DocumentoSbom`, `AscoltatoreAlert`, `DemoneNotifica`, `EsitoVerifica`, `ComponenteGiaRegistratoException`).

## 3. Stack e versioni

| Cosa | Scelta | Requisito |
|---|---|---|
| Java | JDK 21, `maven.compiler.release=21`, enforcer `requireJavaVersion [21,)` | rnf-20, rnf-32 |
| Build | Maven 3.9.x, progetto multi-modulo | rnf-20 |
| Contratti | contratto già scritto in `src/smart-contract/` (mantieni la sua versione di Solidity e le sue dipendenze); Foundry (forge, anvil, cast) per test, deploy e misure | rnf-21 |
| Client EVM | web3j (ultima 4.x stabile) + wrapper generato dall'ABI | — |
| SBOM | `org.cyclonedx:cyclonedx-core-java` (versione più recente con `Version.VERSION_17`) | rf-01_01 |
| purl | `com.github.package-url:packageurl-java` | rnf-13 |
| Grafo Maven | `org.apache.maven.shared:maven-dependency-tree` | rf-01_04 |
| Scanner | Grype ≥ 0.115.0, processo esterno | rnf-22, rnf-32 |
| Archivio fuori catena | IPFS (Kubo, API HTTP su `:5001`) | rf-06_05 |
| Test | JUnit 5, AssertJ, Mockito, `forge test`, maven-invoker-plugin per i progetti di prova | rnf-17, rnf-19 |
| Copertura | JaCoCo (soglia LINE 0.80 per modulo) e `forge coverage` ≥ 80% righe | rnf-19 |

Tutte le dipendenze devono avere licenza open source compatibile (Apache-2.0/MIT); licenza del progetto: Apache-2.0.

Ambiente locale (la macchina di sviluppo è **Arch Linux**):
```bash
curl -L https://foundry.paradigm.xyz | bash && foundryup
yay -S grype-bin            # AUR; in alternativa: curl -sSfL https://get.anchore.io/grype | sudo sh -s -- -b /usr/local/bin
grype version               # deve essere ≥ 0.115.0
grype db update
docker run -d --name ipfs -p 127.0.0.1:5001:5001 -p 127.0.0.1:8080:8080 ipfs/kubo:latest
```

### 3.1 Esecuzione anche tramite Docker (obbligatoria)

Tutto il backend (contratto, libreria, plugin, demone) e **tutti** i test devono girare in due modi equivalenti:
1. **in locale**, con gli strumenti installati sulla macchina;
2. **solo con Docker**, partendo da un clone pulito, senza JDK, Maven, Foundry o Grype sulla macchina.

Il secondo modo non sostituisce il primo: `mvn -B verify` in locale deve continuare a funzionare senza Docker.

**File da creare**
- `docker/Dockerfile` → immagine `begrape-sviluppo` per build e test:
  - base `maven:3.9-eclipse-temurin-21`;
  - Grype: `COPY --from=anchore/grype:<tag> /grype /usr/local/bin/grype` (binario statico);
  - Foundry (forge, cast, anvil): copiali dall'immagine `ghcr.io/foundry-rs/foundry:<tag>`; aggiungi un `RUN forge --version && anvil --version && grype version` che faccia fallire la build dell'immagine se un binario non parte. Se i binari dell'immagine Foundry non sono compatibili con la libc della base, scarica nel Dockerfile l'archivio Linux ufficiale della release fissata da GitHub e verifica il checksum;
  - tag di tutte le immagini **fissati** (niente `latest`): alla prima build leggi le versioni e scrivile nel Dockerfile e in `docs/note-implementazione.md`. Grype ≥ 0.115.0;
  - `WORKDIR /workspace`; niente sorgenti copiati nell'immagine: il repo si monta come volume.
- `docker/Dockerfile.demone` → immagine `begrape-demone` multi-stage: build con Maven, esecuzione su `eclipse-temurin:21-jre`, utente non root, `ENTRYPOINT ["java", "-jar", "/app/begrape-daemon.jar"]`. **Nessuna chiave** nell'immagine né nelle variabili (rnf-31).
- `docker-compose.yml` alla radice, rete `begrape`:
  - `anvil`: immagine Foundry, `anvil --host 0.0.0.0 --chain-id 31337`, porta `127.0.0.1:8545:8545`, healthcheck con `cast chain-id`;
  - `ipfs`: `ipfs/kubo:<tag>`, porte `127.0.0.1:5001:5001` e `127.0.0.1:8080:8080` (l'API di Kubo non va esposta su tutte le interfacce), healthcheck su `/api/v0/version`;
  - `sviluppo`: immagine `begrape-sviluppo`, repo montato su `/workspace`, variabili `HOME=/workspace/.docker-cache/home`, `GRYPE_DB_CACHE_DIR=/workspace/.docker-cache/grype`, `MAVEN_OPTS=-Dmaven.repo.local=/workspace/.docker-cache/m2`, `BEGRAPE_URL_NODO=http://anvil:8545`, `BEGRAPE_URL_IPFS=http://ipfs:5001`; dipende da `anvil` e `ipfs` solo nei comandi che li usano (profili compose);
  - `demone` (profilo `demone`): immagine `begrape-demone`, `demone.properties` montato in sola lettura, URL del nodo `http://anvil:8545`.
  La cache in `.docker-cache/` (nella `.gitignore`) evita di riscaricare dipendenze Maven, base dati di Grype e compilatori solc a ogni esecuzione, e i file creati appartengono all'utente della macchina.
- `docker/esegui.sh` → unico punto d'ingresso, esegue i container con `--user "$(id -u):$(id -g)"` così `target/` e `out/` non diventano di root:

| Comando | Cosa fa |
|---|---|
| `docker/esegui.sh immagini` | build di `begrape-sviluppo` e `begrape-demone` |
| `docker/esegui.sh grype-db` | `grype db update` nella cache |
| `docker/esegui.sh test` | `forge build && forge test` in `src/smart-contract/`, poi `mvn -B clean verify` (unit test + soglie JaCoCo) |
| `docker/esegui.sh it` | avvia `anvil` e `ipfs`, deploy del contratto, `mvn -B verify -Pit` con gli URL dei servizi compose |
| `docker/esegui.sh copertura` | `forge coverage --report summary` + report JaCoCo |
| `docker/esegui.sh gas` | benchmark del gas (§9.3), scrive in `docs/gas/` |
| `docker/esegui.sh demo` | avvia i servizi ed esegue `demo/demo.sh` dentro `sviluppo` |
| `docker/esegui.sh demone` | avvia il demone in container |
| `docker/esegui.sh ferma` | `docker compose down` (non cancella i volumi) |

**Conseguenze sul codice**
- Nessun indirizzo fisso nel codice: URL del nodo, di IPFS, percorso di Grype e indirizzo del registro arrivano da parametro Maven **o** da variabile d'ambiente (`BEGRAPE_URL_NODO`, `BEGRAPE_URL_IPFS`, `BEGRAPE_PERCORSO_GRYPE`, `BEGRAPE_INDIRIZZO_REGISTRO`), con il parametro che prevale. Valori predefiniti: quelli della §7.2.
- I test di integrazione usano un nodo esterno se è impostata `BEGRAPE_URL_NODO` (caso Docker), altrimenti avviano `anvil` come processo (caso locale). Lo stesso per IPFS con `BEGRAPE_URL_IPFS`.
- `demo/demo.sh`: se trova `BEGRAPE_URL_NODO` usa i servizi già attivi, altrimenti avvia Anvil e IPFS in locale. Deve dare lo stesso esito nei due modi.
- Script e percorsi senza assunzioni sulla macchina (niente `/home/...`, niente percorsi assoluti dell'utente).
- Le immagini non si pubblicano su nessun registro (rnf-30).

## 4. Struttura del repository

```
begrape/
├── CLAUDE.md
├── README.md                         installazione, uso, demo
├── pom.xml                           parent it.team34.begrape:begrape-parent
├── src/smart-contract/               CONTRATTO GIÀ SCRITTO DAL GRUPPO (non spostare)
│   ├── <contratto esistente>.sol     es. SbomRegistry.sol
│   ├── foundry.toml                  se manca, crealo qui (src/test/script relativi a questa cartella),
│   │                                 con fs_permissions per scrivere docs/gas
│   ├── test/SbomRegistry.t.sol       test per requisito (da aggiungere)
│   ├── test/GasBenchmark.t.sol       rnf-34 (da aggiungere)
│   └── script/Deploy.s.sol, script/ConcediRuoli.s.sol (da aggiungere se mancano)
├── begrape-core/                     libreria Java (jar + test-jar con i fake)
├── begrape-maven-plugin/             plugin, prefisso "begrape"
├── begrape-daemon/                   demone di notifica (jar eseguibile, shade)
├── examples/                         progetti di prova (NON pubblicati, rnf-30)
│   ├── vulnerabile-log4j/            dipende da log4j-core 2.14.1
│   ├── livello-d/ livello-c/ livello-b/ app-a/   catena a 4 livelli
├── docker/                           Dockerfile, Dockerfile.demone, esegui.sh (§3.1)
├── docker-compose.yml                anvil, ipfs, sviluppo, demone
├── demo/demo.sh                      scenario completo (locale o Docker)
└── docs/
    ├── note-implementazione.md       scelte, punti aperti risolti, limiti (C5)
    ├── tracciabilita.md              requisito → codice → test
    └── gas/                          CSV e tabella delle misure (rnf-34)
```

`groupId` `it.team34.begrape`, package radice `it.team34.begrape`. Codice, commenti, messaggi d'errore e log in **italiano**; identificatori del contratto in inglese.

## 5. Contratto `SbomRegistry` (già scritto, in `src/smart-contract/`)

Questa sezione **non è una specifica da implementare da zero**: è la lista di ciò che il contratto esistente deve garantire, usata per verificarlo. Nomi, firme e struct del contratto del gruppo prevalgono su quelli scritti qui (vedi §2). Se il contratto non usa OpenZeppelin ma gestisce i ruoli a mano, va bene purché i requisiti siano rispettati; non introdurre OpenZeppelin solo per uniformarti a questo file. Se manca qualcosa che serve a un Must (per esempio `register` singolo che rifiuta il purl già presente, `componentCount`/`componentIdAt` per la riscansione, il ritiro, gli eventi con l'account), aggiungilo con il minimo di modifiche.

### 5.1 Vincoli
- **Non aggiornabile** (rnf-33): niente proxy, niente `delegatecall`, niente `selfdestruct`, nessuna funzione che modifichi hash o purl di un componente (rf-11_03).
- Controllo degli accessi (OpenZeppelin `AccessControl` o l'equivalente già presente nel contratto): `DEFAULT_ADMIN_ROLE` al deployer nel costruttore (rf-13_04), `REGISTRANT_ROLE`, `REPORTER_ROLE`. `grantRole`/`revokeRole` ed eventi `RoleGranted`/`RoleRevoked` (con `sender`) vengono da OZ (rf-13_01–03, rf-12_03). La revoca non tocca i dati già scritti (rf-13_05).
- Sulla catena solo indirizzi, nessun dato personale (rnf-28).
- Identificativo componente: `id = keccak256(bytes(purl))`, calcolato **dal contratto** sul purl ricevuto. Chiave vulnerabilità: `vulnKey = keccak256(bytes(vulnId))`. La **normalizzazione** (purl canonico, vulnId trim + maiuscolo) la fa la libreria prima di chiamare il contratto.

### 5.2 Interfaccia di riferimento
```solidity
enum Severity { Low, Medium, High, Critical }          // scala di rf-03_01

struct ComponentInput {
    string purl; string license;
    bytes32 sbomHash;        // bytes32(0) per le dipendenze (rf-06_11)
    string sbomRef;          // "" per le dipendenze; "ipfs://<CID>" per il progetto
    bytes32[] dependencies;  // id delle dipendenze dirette, già registrate
}
struct Component {
    string purl; string license; address registrant; uint64 registeredAt;
    bytes32 sbomHash; string sbomRef; bool exists;
}
struct Vulnerability {
    string vulnId; Severity severity; address reporter; uint64 reportedAt;
    bool withdrawn; uint64 withdrawnAt;
}

// scrittura
function register(ComponentInput calldata c) external returns (bytes32 id);          // REGISTRANT; revert AlreadyRegistered (rf-06_02)
function registerBatch(ComponentInput[] calldata cs) external returns (uint256 n);   // REGISTRANT; salta i già registrati (rf-06_07, rf-06_11), restituisce quanti ne ha registrati
function report(bytes32 componentId, string calldata vulnId, Severity s) external;   // REPORTER
function withdraw(bytes32 componentId, string calldata vulnId) external;             // REPORTER, solo il segnalatore originale

// lettura (nessun ruolo, rf-07_07)
function getComponent(bytes32 id) external view returns (Component memory);          // exists=false → non registrato (rf-07_06)
function getDependencies(bytes32 id) external view returns (bytes32[] memory);
function getDependents(bytes32 id) external view returns (bytes32[] memory);
function getVulnerabilities(bytes32 id) external view returns (Vulnerability[] memory); // incluse le ritirate (rf-10_01)
function isReported(bytes32 id, string calldata vulnId) external view returns (bool);   // true solo se attiva
function componentCount() external view returns (uint256);
function componentIdAt(uint256 i) external view returns (bytes32);                    // per la riscansione
function idOf(string calldata purl) external pure returns (bytes32);

// errori
error AlreadyRegistered(bytes32 id);
error DependencyNotRegistered(bytes32 id);
error ComponentNotRegistered(bytes32 id);
error AlreadyReported(bytes32 id, bytes32 vulnKey);
error NotReported(bytes32 id, bytes32 vulnKey);
error NotOriginalReporter(bytes32 id, bytes32 vulnKey, address reporter);
error EmptyPurl();
// + AccessControlUnauthorizedAccount(address, bytes32) di OZ

// eventi (account + blocco = attribuzione e momento, rf-12_03)
event ComponentRegistered(bytes32 indexed id, string purl, address indexed registrant, uint64 timestamp);
event VulnerabilityReported(bytes32 indexed componentId, bytes32 indexed vulnKey, string vulnId, Severity severity, address indexed reporter, uint64 timestamp);
event VulnerabilityWithdrawn(bytes32 indexed componentId, bytes32 indexed vulnKey, string vulnId, address indexed reporter, uint64 timestamp);
event Alert(bytes32 indexed affected, bytes32 indexed origin, string affectedPurl, string originPurl, string vulnId, Severity severity);
```

### 5.3 Semantica
- **Registrazione**: memorizza purl, licenza, registrante (`msg.sender`), `registeredAt = block.timestamp`, hash, riferimento, dipendenze (rf-06_01). Ogni dipendenza deve esistere, altrimenti `DependencyNotRegistered` e **revert dell'intero batch** (rf-06_03). Scrive l'arco anche in `dependents` della dipendenza (archi inversi). Assegna a ogni componente un indice progressivo (array `ids`), usato per `componentIdAt` e per la propagazione.
- **Segnalazione** (rf-08_01–05, 08_07): richiede componente registrato (`ComponentNotRegistered`); se esiste una segnalazione **attiva** con la stessa chiave → `AlreadyReported`. Se esiste ma è ritirata, la **riattiva** con nuovo segnalatore, data e gravità. Emette `VulnerabilityReported`, poi propaga.
- **Propagazione** in transazione, visita in ampiezza sui `dependents` a partire dal componente segnalato, con `bool[] visited` in memoria indicizzato dall'indice del componente: un solo `Alert` per componente anche se raggiungibile da più percorsi (rf-08_05); il primo `Alert` è sul componente segnalato stesso (`affected == origin`). Nessuna scrittura in storage per gli stati «colpito»: lo stato si **ricava in lettura** dalla chiusura delle dipendenze, così un componente registrato dopo la segnalazione risulta colpito (rf-08_09). Limite (da scrivere in note, C5): la memoria cresce con il numero totale di componenti; va bene per il prototipo.
- **Ritiro** (rf-08_10): solo il segnalatore originale; imposta `withdrawn`, `withdrawnAt`, emette `VulnerabilityWithdrawn`. La voce resta in `getVulnerabilities`; lo storage tiene lo stato corrente, la storia completa sta negli eventi.
- Se il contratto del gruppo esiste già con semantica diversa su questi punti, adeguala solo se un test di requisito Must fallisce; altrimenti documenta.

### 5.4 Test Foundry (`forge test`), uno o più per requisito, nome `test_rf_XX_YY_descrizione`
Copri almeno: registrazione e campi (06_01), `register` su purl esistente → revert (06_02), dipendenza mancante → revert del batch (06_03), batch ripetuto senza duplicati (06_07), hash invariato dopo ri-registrazione con hash diverso (11_03), ruoli mancanti → revert (12_01, 12_02, 13_03), deployer admin (13_04), revoca che lascia intatti i dati (13_05), grant/revoke (13_01, 13_02), alert su catena di 4 livelli e su diamante con un solo evento per nodo (08_03–05, `vm.expectEmit` / `vm.recordLogs`), doppia segnalazione → `AlreadyReported` (08_07), ritiro e ri-segnalazione (08_10), letture senza ruolo (07_07), non registrato → `exists=false` (07_06). Fuzz test su ordine di registrazione e propagazione. `forge coverage` ≥ 80% righe.

### 5.5 Deploy locale
`script/Deploy.s.sol`: deploy con l'account 0 di Anvil. Su un Anvil appena avviato il primo contratto dell'account 0 finisce all'indirizzo **`0x5FbDB2315678afecb367f032d93F642f64180aa3`**: usalo come **valore predefinito** di `indirizzoRegistro` nel plugin (così in sola lettura nessun parametro è obbligatorio, ru-04). `script/ConcediRuoli.s.sol`: `REGISTRANT_ROLE` all'account 1, `REPORTER_ROLE` all'account 2 (indirizzi da variabili d'ambiente). Le chiavi si prendono dall'output di `anvil` e si passano da variabile d'ambiente: **mai scritte in file del repo**.

### 5.6 Wrapper Java
Genera il wrapper web3j dall'ABI e dal bytecode prodotti da `forge build` in `src/smart-contract/out/<Contratto>.sol/<Contratto>.json` (codegen di web3j, package `it.team34.begrape.registro.contratto`) e **committalo**, così la build Java non richiede Foundry. Annota in README il comando per rigenerarlo.

## 6. Libreria `begrape-core`

### 6.1 Architettura a porte e adattatori (rnf-17, rnf-18)
I servizi dipendono **solo da interfacce**; sostituire scanner, archivio o client blockchain non tocca le classi dei servizi.

```
it.team34.begrape
├── BeGrape                       facciata pubblica + builder (rf-05_01, rf-05_02)
├── dominio/   Componente, RichiestaRegistrazione, Vulnerabilita, Segnalazione, StatoSicurezza,
│              Alert, Gravita, OrigineVulnerabilita {SCANNER, REGISTRO}, EsitoVerifica
│              {CONFORME, NON_CONFORME, NON_VERIFICABILE}, RisultatoVerifica, Ruolo, DocumentoSbom, Purl
├── porte/     ClientRegistro, ArchivioSbom, Scanner, AscoltatoreAlert, Sottoscrizione
├── servizi/   ServizioRegistrazione, ServizioInterrogazione, ServizioSegnalazione,
│              ServizioVerificaIntegrita, ServizioRiscansione, ServizioRuoli
├── registro/  ClientRegistroWeb3j (+ contratto/ wrapper generato), DecodificatoreErrori
├── archivio/  ArchivioIpfs, ArchivioFileSystem
├── scanner/   ScannerGrype, LettoreReportGrype
├── sbom/      LettoreSbom (CycloneDX JSON → DocumentoSbom), OrdinatoreTopologico
└── errori/    BeGrapeException e sottoclassi
```

Usa `record` per gli oggetti di dominio e `Optional` invece di `null`.

### 6.2 Porte
```java
public interface ClientRegistro {
    boolean disponibile();                                   // eth_chainId entro il timeout
    Optional<Componente> componente(String purl);
    List<String> dipendenzeDirette(String purl);             // purl
    List<String> dipendentiDiretti(String purl);
    List<Segnalazione> segnalazioni(String purl);            // del componente stesso, ritirate incluse
    boolean segnalataAttiva(String purl, String idVulnerabilita);
    long numeroComponenti();
    String purlAllIndice(long i);
    String registra(RichiestaRegistrazione r);               // eccezione se già presente
    int registraBatch(List<RichiestaRegistrazione> lotto);
    void segnala(String purl, String idVulnerabilita, Gravita g);
    void ritira(String purl, String idVulnerabilita);
    void concediRuolo(Ruolo r, String indirizzo);
    void revocaRuolo(Ruolo r, String indirizzo);
    Sottoscrizione sottoscrivi(Set<String> purl, AscoltatoreAlert ascoltatore);
}
public interface ArchivioSbom { String archivia(byte[] sbom); byte[] recupera(String riferimento); }
public interface Scanner {
    boolean disponibile(); String versione(); Optional<String> dataBaseDati();
    List<Vulnerabilita> analizza(DocumentoSbom sbom);
}
public interface AscoltatoreAlert { void suAlert(Alert alert); }
public interface Sottoscrizione extends AutoCloseable { void close(); }
```

### 6.3 Servizi
- **ServizioRegistrazione** (rf-06_*):
  - `registraSbom(DocumentoSbom sbom, Optional<byte[]> fileSbomProgetto)`:
    1. scarta i purl SNAPSHOT (rf-06_10) e i purl non validi (rnf-13), con avviso; gli archi verso componenti scartati vengono tolti, con avviso;
    2. ordine topologico (Kahn; ciclo → errore), ogni componente dopo le sue dipendenze (rf-06_04);
    3. dipendenze senza hash né riferimento (rf-06_11); se già registrate le salta il contratto;
    4. il componente del progetto, se presente `fileSbomProgetto`: `archivio.archivia(bytes)` → riferimento; SHA-256 degli **stessi byte** → `sbomHash` (rf-06_05, rf-06_06);
    5. lotti come in §6.5.
  - `registra(RichiestaRegistrazione)`: singolo componente; se esiste già → `ComponenteGiaRegistratoException` (rf-06_02, rf-05_03). Questa è la risoluzione del punto aperto: `register` rifiuta, `registerBatch` (flusso SBOM) riusa.
- **ServizioInterrogazione** (rf-07_*, rf-10_01): `componente`, `dipendenzeDirette`, `dipendenzeTransitive` (BFS, tutte e sole, ciascuna una volta, radice esclusa), `dipendentiDiretti`, `dipendentiTransitivi`, `statoSicurezza(purl)`:
  - non registrato → `StatoSicurezza.nonRegistrato` (rf-07_06);
  - altrimenti BFS sulla chiusura delle dipendenze **come registrate**, tenendo il predecessore per ricostruire il percorso più corto (`app → spring-boot → log4j-core`);
  - `segnalazioni()` di ogni nodo, **senza cache** (le chiusure invece si possono tenere in cache, non cambiano);
  - stato `VULNERABILE` se ha segnalazioni attive proprie, `COLPITO` se le ha solo una dipendenza, `INTEGRO` altrimenti; gravità efficace = massima tra le **non ritirate**;
  - per ogni segnalazione: id, gravità, data, segnalatore, componente d'origine, ritiro (rf-10_01) e percorso.
- **ServizioSegnalazione** (rf-08_*, rf-09_*): `segnala` (normalizza vulnId, controlla `segnalataAttiva` prima di spendere gas, mappa `AlreadyReported` → `VulnerabilitaGiaSegnalataException`), `ritira`, `sottoscrivi(Set<String> purl, AscoltatoreAlert)` → consegna componente colpito, origine, id, gravità (rf-09_02).
- **ServizioVerificaIntegrita** (rf-11_01, 11_02): `verifica(purl)` → `RisultatoVerifica(esito, dataRegistrazione, hashAtteso, hashCalcolato)`. `CONFORME` solo se SHA-256 del file recuperato coincide; `NON_VERIFICABILE` se componente non registrato, senza hash/riferimento, o file non recuperabile/timeout; `NON_CONFORME` se diverso.
- **ServizioRiscansione** (rf-14_01): elenca i componenti registrati (`numeroComponenti`/`purlAllIndice`), costruisce un `DocumentoSbom` CycloneDX con quei purl, lo passa allo `Scanner`, segnala ogni vulnerabilità di gravità ≥ low non già attiva. Restituisce un riepilogo (nuove segnalazioni, già presenti, ignorate).
- **ServizioRuoli** (rf-13_01, 13_02): concede/revoca, solo con credenziali dell'amministratore.

### 6.4 Facciata `BeGrape`
```java
BeGrape bg = BeGrape.builder()
    .urlNodo("http://127.0.0.1:8545")
    .indirizzoRegistro("0x5FbD...0aa3")
    .credenziali(Optional.of(chiave))       // vuoto → solo letture (rf-04_05)
    .archivio(new ArchivioIpfs(URI.create("http://127.0.0.1:5001"), Duration.ofSeconds(30)))
    .scanner(new ScannerGrype(Path.of("grype"), Duration.ofSeconds(120)))
    .build();
```
Metodi pubblici: registrazione, interrogazione, stato di sicurezza, segnalazione, ritiro, sottoscrizione agli alert, verifica di integrità, riscansione, gestione ruoli (rf-05_01). Nessuna dipendenza da Maven (rf-05_02): test che usa la facciata da un `main` semplice.

### 6.5 Registrazione a lotti (promemoria del gruppo, da rispettare)
- Stima per componente: **53.000 + 91.000 × numero di dipendenze** gas. Aggiungi componenti al lotto finché la somma resta sotto **15.000.000** (metà del limite di blocco di 30M).
- **Una sola `eth_estimateGas` per lotto**: sotto soglia → invia con limite = stima × 1,2; sopra → dimezza il lotto e stima di nuovo. Non cercare la dimensione per tentativi.
- Ciclo **sequenziale**: costruisci → stima → invia → **attendi la ricevuta** → lotto successivo (i lotti successivi dipendono dai precedenti, la stima fallirebbe con `DependencyNotRegistered`).
- Limite di gas sempre dalla stima, mai fisso (usa un `ContractGasProvider` che restituisce il valore stimato).
- Tetto di sicurezza 50 componenti per lotto (dimensione in byte della transazione).
- Il revert in `estimateGas` va decodificato prima di spendere gas.

### 6.6 Client web3j
- `ClientRegistroWeb3j(urlNodo, indirizzo, Optional<Credentials>, Duration timeout)`: senza credenziali usa `ReadonlyTransactionManager` e qualsiasi scrittura lancia `CredenzialiMancantiException` (rf-04_05, rnf-31). Con credenziali `RawTransactionManager` con chainId letto dal nodo.
- `HttpService` con OkHttp: connect/read/write timeout = 30 s (rnf-06).
- **Controllo rete locale (rnf-25)**: alla prima connessione leggi `eth_chainId`; se diverso da **31337** lancia `ReteNonConsentitaException` («Il registro è su una rete con chainId X. Azione: BeGrape opera solo su una rete locale Anvil (chainId 31337)»).
- Cache in memoria per esecuzione: `id → purl`, chiusure delle dipendenze. Mai cache delle segnalazioni.
- `DecodificatoreErrori`: confronta i primi 4 byte del revert con i selettori (`Hash.sha3String("DependencyNotRegistered(bytes32)").substring(0,10)` ecc.) e mappa: `AlreadyRegistered` → `ComponenteGiaRegistratoException`, `DependencyNotRegistered` → `DipendenzaNonRegistrataException` (con il purl mancante, risolto dall'id), `AccessControlUnauthorizedAccount` → `AccountNonAutorizzatoException` (con ruolo richiesto), `ComponentNotRegistered` → `ComponenteNonRegistratoException`, `AlreadyReported` → `VulnerabilitaGiaSegnalataException`, `NotOriginalReporter` → `AccountNonAutorizzatoException` (rf-05_03).
- Sottoscrizione: filtro sui log con topic0 = firma di `Alert`, topic1 ∈ id dei purl richiesti (rf-09_01); polling del filtro su HTTP.

### 6.7 Archivio
- `ArchivioIpfs`: `POST /api/v0/add?pin=true` multipart con `java.net.http.HttpClient` (niente librerie esterne), riferimento `ipfs://<CID>`; recupero con `POST /api/v0/cat?arg=<CID>`. Timeout 30 s → `ArchivioNonRaggiungibileException` (rnf-06).
- `ArchivioFileSystem`: cartella locale, riferimento `file://...`; per i test e per chi non ha IPFS.

### 6.8 Scanner Grype
- Versione: `grype version -o json` → campo `version`; se < 0.115.0 → `ScannerNonCompatibileException` (rnf-32). Se il comando non esiste → `disponibile() == false`.
- Data della base dati: `grype db status -o json` (leggi il campo della data di costruzione; ispeziona l'output reale e fai un parsing tollerante) (rnf-11).
- Analisi: `grype sbom:<percorso> -o json --by-cve`, timeout configurabile, stderr catturato. Non usare `--fail-on`: la decisione la prende il plugin.
- Parsing: `matches[].vulnerability.id`, `.severity` (`Critical`, `High`, `Medium`, `Low`, `Negligible`, `Unknown`), `artifact.purl` (rf-02_05). Id normalizzati in maiuscolo.
- `Gravita`: `UNKNOWN < NEGLIGIBLE < LOW < MEDIUM < HIGH < CRITICAL`. Negligible/unknown compaiono nel report ma non superano mai una soglia e non vengono segnalate al registro (il contratto accetta solo low–critical, rf-08_01).

### 6.9 Errori (rf-05_03, rnf-16)
`BeGrapeException` (unchecked) con `causa()` e `azioneCorrettiva()`; `getMessage()` = `"<causa>. Azione: <azione correttiva>"`. **Ogni** eccezione e ogni messaggio d'errore del plugin e del demone ha entrambe le parti. Esempio: «La dipendenza pkg:maven/org.example/lib@1.0 non è registrata nel registro. Azione: registrare prima le dipendenze (la libreria lo fa in ordine topologico con registraSbom)».

### 6.10 Test della libreria
- Fake in `src/test/java/.../testkit` pubblicati come **test-jar**: `ClientRegistroInMemoria` (stessa semantica del contratto, compresi errori, salti del batch, propagazione con un alert per nodo), `ArchivioInMemoria`, `ScannerFinto`. Plugin e demone li usano in test (rnf-17).
- Test di integrazione `*IT` con Anvil reale (deploy con il bytecode del wrapper): se è impostata `BEGRAPE_URL_NODO` usano quel nodo (Docker), altrimenti avviano `anvil` come processo su una porta libera (locale). Eseguiti nel profilo `-Pit`, saltati con messaggio chiaro se non c'è né l'una né l'altro.
- Ogni test di requisito ha `@Tag("rf-XX_YY")` e `@DisplayName` che inizia con l'id.

## 7. Plugin `begrape-maven-plugin`

### 7.1 Goal
- `begrape:verifica` (`VerificaMojo`), `defaultPhase = VERIFY`, `requiresDependencyResolution = RUNTIME`, thread-safe. Basta dichiararlo nel pom con l'execution e `mvn verify` lo esegue (rf-04_01).
- `begrape:riscansiona` (`RiscansionaMojo`), `requiresProject = false`, non interattivo, usabile da cron/CI (rf-14_01).

Il Mojo è sottile: legge i parametri, costruisce le dipendenze e delega a `FlussoVerifica` (classe Java normale, testata con i fake). Questo serve anche alla copertura dell'80%.

### 7.2 Parametri (tutti con valore predefinito: in sola lettura nessuno è obbligatorio, ru-04)
URL del nodo, URL di IPFS, percorso di Grype e indirizzo del registro si possono dare anche con le variabili d'ambiente della §3.1; il parametro Maven prevale.

| Parametro (`-D`) | Predefinito | Note |
|---|---|---|
| `begrape.soglia` | `high` | `low`, `medium`, `high`, `critical`; altro → errore che nomina il parametro (rf-03_01, rf-04_03) |
| `begrape.urlNodo` | `http://127.0.0.1:8545` | |
| `begrape.indirizzoRegistro` | `0x5FbDB2315678afecb367f032d93F642f64180aa3` | |
| `begrape.falliSeRegistroIrraggiungibile` | `true` | rf-04_04 |
| `begrape.percorsoGrype` | `grype` | |
| `begrape.urlIpfs` | `http://127.0.0.1:5001` | |
| `begrape.timeoutSecondi` | `30` | rnf-06 |
| `begrape.fileChiaveRegistrante` | — | alternativa: variabile d'ambiente `BEGRAPE_CHIAVE_REGISTRANTE` |
| `begrape.fileChiaveSegnalatore` | — | alternativa: `BEGRAPE_CHIAVE_SEGNALATORE` |

Credenziali (rnf-10): solo da variabile d'ambiente o da file **fuori** da `${project.basedir}`. Se il file è dentro il progetto → errore che lo dice e indica di spostarlo. Le chiavi non vanno mai in log, report o eccezioni (test che scansiona il log alla ricerca della chiave). Un parametro di file indicato ma inesistente → interruzione con messaggio che nomina il parametro (rf-04_03).

### 7.3 Flusso di `verifica` (`FlussoVerifica.esegui()`)
1. **Parametri**: validazione; errori → `MojoExecutionException` con nome del parametro (rf-04_03).
2. **SBOM** (rf-01_01, rf-01_04): `GeneratoreSbom` costruisce il grafo risolto con `DependencyCollectorBuilder` (scope compile + runtime), crea un `Bom` CycloneDX con `metadata.component` = progetto, un componente per artefatto con `bom-ref` = purl `pkg:maven/g/a@v?type=jar` (canonicalizzato con packageurl-java), licenza dal POM dell'artefatto (`ProjectBuilder`, cache; se assente `NOASSERTION`), sezione `dependencies` con gli archi diretti. Serializza in JSON **CycloneDX 1.7** in `target/begrape/bom.json`. **Niente dati personali** (rnf-29): non inserire `authors`, `manufacturer`, contatti, sviluppatori o e-mail; test che verifica l'assenza di `@` e di campi `authors`/`contact` nel file.
3. **Lettura SBOM**: `LettoreSbom` → `DocumentoSbom` (componenti + archi diretti).
4. **Registro** (rf-02_01, rf-04_04, rnf-06): `disponibile()` entro il timeout. Se non raggiungibile: con `falliSeRegistroIrraggiungibile=true` la build fallisce (frammento `break` di SD1); altrimenti avviso e si prosegue con la sola scansione. Per ogni componente: registrato o no, stato di sicurezza con chiusura e percorso (`ServizioInterrogazione.statoSicurezza`).
5. **Scanner** (rf-02_02, rf-02_03, rnf-05, rnf-11): se `disponibile()`, analizza **tutta** la SBOM, registrati e non. Se manca, prosegue con i soli dati del registro ed elenca nel report i componenti **non analizzati** (`nonAnalizzati(purl)`), distinti da quelli analizzati senza vulnerabilità.
6. **Report nel log** (rf-02_06, rnf-11): intestazione con versione di Grype e data della base dati; una riga per vulnerabilità con componente, id, gravità, origine (`scanner` o `registro`) e, per il registro, componente d'origine e percorso; sezione componenti non analizzati; sezione componenti non registrati. Ordine: gravità decrescente (gratuito, aiuta la lettura).
7. **Decisione**: fallisce se lo scanner trova almeno una vulnerabilità con gravità ≥ soglia (rf-03_02) **oppure** un componente della SBOM risulta nel registro vulnerabile o colpito con gravità efficace ≥ soglia, contando solo le segnalazioni non ritirate (rf-03_03); altrimenti la build prosegue (rf-03_04).
8. **Registrazione dipendenze** (solo con credenziali di registrante, rf-04_05): `registraSbom` senza il componente del progetto. Consentita anche se la build fallirà (rf-06_12), serve alle segnalazioni.
9. **Segnalazione** (solo con credenziali di segnalatore, rf-08_08): per ogni vulnerabilità dello scanner con gravità ≥ low su un componente registrato non SNAPSHOT, se `segnalataAttiva` è falso → `segnala`. Errori singoli → avviso, non interrompono il flusso.
10. **Registrazione del progetto** (rf-06_05, 06_06, 06_12): solo se la build **non** fallisce, ci sono credenziali di registrante e la versione non è SNAPSHOT: archivia `bom.json`, hash SHA-256 degli stessi byte, registra il progetto con dipendenze dirette, hash e riferimento.
11. Se la decisione al passo 7 è di fallire → `MojoFailureException` con riepilogo (il codice di uscita di Maven riporta l'esito).

Il tempo aggiunto a `mvn verify` con 100 componenti già registrati deve restare **≤ 30 s** con Anvil locale e base dati di Grype aggiornata (rnf-01): una sola esecuzione di Grype, cache delle chiusure, nessuna transazione se non serve. Misuralo nel test di prestazione del profilo `-Pit` e scrivi il risultato in `docs/note-implementazione.md`.

### 7.4 Test del plugin
- Unit test di `FlussoVerifica` con i fake per ogni ramo: soglie, registro irraggiungibile (entrambi i valori), Grype assente, credenziali assenti, solo registrante, solo segnalatore, SNAPSHOT, build fallita senza registrazione del progetto.
- Test di `GeneratoreSbom` (CycloneDX 1.7 valido, purl per ogni componente, grafo, niente dati personali).
- Integration test con **maven-invoker-plugin** (profilo `-Pit`, richiede Anvil, Grype, IPFS):
  - `examples/vulnerabile-log4j` (log4j-core **2.14.1**, soglia high) → la build **fallisce** e il log contiene `CVE-2021-44228`, `critical`, `log4j-core` (criterio UN-02);
  - stesso progetto con log4j-core 2.17.1 e nessuna vulnerabilità ≥ high → la build passa;
  - confronto differenziale: l'insieme delle vulnerabilità del report contiene tutte quelle di `grype sbom:target/begrape/bom.json -o json --by-cve` eseguito a mano (rnf-05).

## 8. Demone `begrape-daemon`

- `DemoneNotifica implements AscoltatoreAlert`: riceve gli alert dalla sottoscrizione e li inoltra a un `CanaleNotifica` (rf-09_03).
- `CanaleNotifica`: `CanaleLog` (una riga JSON per alert su stdout o file) e `CanaleWebhook` (POST JSON verso un URL, compatibile con ntfy/Slack/Discord tramite URL).
- Configurazione da file `demone.properties` passato con `--config`: `urlNodo`, `indirizzoRegistro`, `purl.osservati` (separati da virgola), `canale=log|webhook`, `webhook.url`, `timeoutSecondi`.
- **Nessuna chiave privata** (rnf-31): `ClientRegistroWeb3j` senza credenziali; se nel file compare una proprietà che somiglia a una chiave, il demone si rifiuta di partire con messaggio d'errore.
- Payload: componente colpito, componente d'origine, id vulnerabilità, gravità, blocco, hash della transazione.
- Jar eseguibile con maven-shade-plugin: `java -jar begrape-daemon.jar --config demone.properties`.
- Test con `ClientRegistroInMemoria` (rnf-17) e un IT con Anvil.

## 9. Progetti di prova, demo e misure

### 9.1 Esempi (rnf-30)
Tutti sotto `examples/`, con `maven.deploy.skip=true`, mai pubblicati, mai su reti pubbliche. README di ciascuno con lo scopo.
- `vulnerabile-log4j`: dipende da `org.apache.logging.log4j:log4j-core:2.14.1`.
- Catena a 4 livelli: `livello-d` (dipende da una libreria comune pulita, es. `commons-text` in versione senza CVE note) ← `livello-c` ← `livello-b` ← `app-a`. Versioni non SNAPSHOT (`1.0.0`).

### 9.2 `demo/demo.sh`
1. avvia Anvil e IPFS; deploy del registro; concessione dei ruoli;
2. build con `mvn install` di d, c, b, a con chiave di registrante → tutti registrati con il grafo;
3. avvia il demone osservando `app-a`;
4. con la chiave del segnalatore, `segnala` una vulnerabilità di prova su `livello-d` (tramite una piccola CLI della libreria o `cast send`);
5. verifica che il demone riceva l'alert per d, c, b, a (criterio UN-03), uno per componente;
6. ricostruisci `app-a`: la build fallisce per il registro (rf-03_03), il report mostra il percorso `app-a → livello-b → livello-c → livello-d`;
7. ritira la segnalazione e ricostruisci: la build passa;
8. verifica di integrità di `app-a`: `CONFORME`; altera un byte della copia archiviata (con `ArchivioFileSystem`) → `NON_CONFORME` (criterio UN-05);
9. build di `vulnerabile-log4j`: fallisce con CVE-2021-44228 critical (criterio UN-02).
Lo script stampa a ogni passo l'esito atteso e quello ottenuto ed esce con codice ≠ 0 al primo scostamento.

### 9.3 Misure del gas (rnf-34, C4)
`src/smart-contract/test/GasBenchmark.t.sol` su grafi di **10, 50, 100, 200** componenti, due forme con seme fisso: **catena** (profondità massima) e **DAG casuale** (in media 3 dipendenze). Misura con `gasleft()`:
- registrazione: lotto unico e lotti da 50;
- interrogazione: gas delle `getDependencies` necessarie alla chiusura transitiva (somma delle chiamate view);
- propagazione: `report` sulla foglia da cui dipendono tutti.
Scrive `docs/gas/misure.csv` (`vm.writeLine`, `fs_permissions` in `foundry.toml`) e genera `docs/gas/misure.md` con la tabella. Confronta con le misure del gruppo (100 dipendenze: 101 tx = 8.956.275 gas; lotto unico = 6.324.240) e commenta le differenze.

## 10. Documentazione da consegnare con il codice

- `README.md`: requisiti software, installazione (con i comandi per Arch Linux), **esecuzione con solo Docker** (tabella di `docker/esegui.sh`), dichiarazione del plugin nel `pom.xml` (con execution), parametri, chiavi via variabili d'ambiente, demone, riscansione via cron, demo, rigenerazione del wrapper. Dichiarazione (testo di rnf-27): il sistema supporta inventario e monitoraggio richiesti dal CRA ma da solo non ne garantisce la conformità.
- `docs/note-implementazione.md`:
  - risoluzione dei punti aperti dei diagrammi UML: eccezione per purl già presente (`register` vs `registerBatch`), riscansione (`componentCount`/`componentIdAt` + SBOM sintetica), effetto del ritiro (resta visibile, non conta per la soglia, storia dagli eventi), eccezioni di registra/segnala nel flusso (avvisi, non interrompono), segnalazione su componente non registrato (revert `ComponentNotRegistered`, il plugin registra prima le dipendenze), timeout IPFS (`ArchivioNonRaggiungibileException`), gravità Negligible/Unknown (solo report), thread di `suAlert` nel demone (thread del polling di web3j);
  - **limite del falso positivo**: il grafo del registro descrive le dipendenze come registrate, non come Maven le risolve nel singolo progetto (esempio: `D` registrata con log4j-core 2.14.1, il progetto la risolve a 2.17.1 per «vince la dichiarazione più vicina», ma la build fallisce comunque). Scelta accettata;
  - scelte EVM (C5): niente eventi tra contratti, propagazione in transazione con archi inversi, stato «colpito» ricavato in lettura, memoria della visita;
  - nomi da allineare nei diagrammi UML; tempo misurato per rnf-01; copertura raggiunta.
- `docs/tracciabilita.md`: tabella requisito Must → classe/funzione → test. Generala alla fine leggendo i `@Tag` Java e i nomi dei test Foundry; ogni Must deve avere almeno un test o, se verificabile solo per ispezione (es. rnf-30, rnf-33), la motivazione.

## 11. Requisiti Must (riferimento completo)

### Funzionali (61)
- **rf-01_01** SBOM CycloneDX 1.7 generata dal plugin nella fase verify. **rf-01_04** elenco componenti e dipendenze dirette dalla SBOM.
- **rf-02_01** per ogni componente: registrato? stato di sicurezza. **rf-02_02** Grype su tutti i componenti, registrati e non. **rf-02_03** senza Grype: solo registro + elenco dei non analizzati. **rf-02_05** per ogni vulnerabilità: id, purl, gravità. **rf-02_06** report nel log: componente, id, gravità, origine.
- **rf-03_01** soglia low/medium/high/critical, predefinita high. **rf-03_02** fallisce se lo scanner trova gravità ≥ soglia. **rf-03_03** fallisce se nel registro un componente è vulnerabile o colpito con gravità ≥ soglia. **rf-03_04** altrimenti la build prosegue.
- **rf-04_01** dichiarato nel pom → `mvn verify` basta. **rf-04_03** parametro obbligatorio mancante → interruzione con il nome del parametro. **rf-04_04** registro irraggiungibile → fallisce (predefinito) o prosegue con avviso. **rf-04_05** senza credenziali: letture, scansione, report, nessuna transazione.
- **rf-05_01** API Java per registrazione, interrogazione, segnalazione, sottoscrizione, verifica. **rf-05_02** usabile senza Maven. **rf-05_03** rifiuti del registro come eccezioni: già registrato, dipendenza non registrata, account non autorizzato.
- **rf-06_01** registro: purl, licenza, registrante, data, dipendenze dirette. **rf-06_02** rifiuta purl già presente. **rf-06_03** rifiuta dipendenza non registrata. **rf-06_04** ordine: ogni componente dopo le sue dipendenze. **rf-06_05** SBOM fuori catena. **rf-06_06** hash SHA-256 e riferimento per il progetto. **rf-06_07** ripetere non crea duplicati. **rf-06_08** registra ogni componente non presente, purl con versione. **rf-06_10** niente SNAPSHOT. **rf-06_11** dipendenze registrate senza SBOM propria, riusate se già presenti. **rf-06_12** progetto non registrato se la build fallisce; dipendenze sì.
- **rf-07_01** dati di registrazione da purl. **rf-07_02** dipendenze dirette. **rf-07_03** transitive, tutte e sole, una volta. **rf-07_04** dipendenti diretti. **rf-07_05** dipendenti transitivi. **rf-07_06** esito non registrato. **rf-07_07** letture senza modifiche né credenziali.
- **rf-08_01** segnalatore registra vulnerabilità con id e gravità low–critical su componente registrato. **rf-08_02** componente segnalato vulnerabile. **rf-08_03** dipendenti diretti e transitivi colpiti. **rf-08_04** evento per segnalato e colpiti: purl, purl d'origine, id, gravità. **rf-08_05** un solo evento per componente. **rf-08_07** stessa segnalazione non genera un secondo alert. **rf-08_08** il plugin con credenziali di segnalatore segnala ciò che trova Grype. **rf-08_09** componente registrato dopo la segnalazione risulta colpito. **rf-08_10** ritiro da parte del segnalatore, con traccia.
- **rf-09_01** sottoscrizione per insieme di purl. **rf-09_02** consegna colpito, origine, id, gravità. **rf-09_03** demone inoltra al canale configurato.
- **rf-10_01** stato di sicurezza: per ogni alert id, gravità, data, segnalatore, origine, ritiro.
- **rf-11_01** recupero SBOM, ricalcolo hash, conforme solo se coincide. **rf-11_02** non verificabile distinto da non conforme. **rf-11_03** hash non modificabile.
- **rf-12_01** registrazione rifiutata senza ruolo di registrante. **rf-12_02** segnalazione rifiutata senza ruolo di segnalatore. **rf-12_03** ogni scrittura associata ad account e momento.
- **rf-13_01** concessione ruoli. **rf-13_02** revoca. **rf-13_03** solo l'amministratore. **rf-13_04** il deployer è il primo amministratore. **rf-13_05** la revoca non altera le operazioni passate.
- **rf-14_01** riscansione dei componenti registrati e segnalazione delle nuove vulnerabilità.

### Non funzionali (23)
- **rnf-01** ≤ 30 s in più su `mvn verify`, 100 componenti già registrati, nodo locale, DB Grype aggiornato.
- **rnf-05** il report contiene tutte le vulnerabilità di Grype sulla stessa SBOM.
- **rnf-06** registro o archivio che non rispondono entro 30 s → si applica rf-04_04.
- **rnf-09** lo stato cambia solo con transazioni firmate dal ruolo richiesto.
- **rnf-10** chiavi mai in pom, configurazione del progetto, log o report; solo variabili d'ambiente o file esterni.
- **rnf-11** report con versione di Grype e data della sua base dati.
- **rnf-13** identificatori conformi a purl.
- **rnf-16** ogni messaggio d'errore: causa e azione correttiva.
- **rnf-17** servizi e demone testabili senza blockchain, archivio e scanner reali.
- **rnf-18** sostituire scanner, archivio o client blockchain non modifica i servizi.
- **rnf-19** copertura righe ≥ 80% di libreria, plugin, demone e contratti.
- **rnf-20** Java 21 + Maven. **rnf-21** smart contract EVM. **rnf-22** Grype come processo esterno.
- **rnf-25** solo rete EVM locale. **rnf-26** SBOM leggibile da macchina, almeno le dipendenze di primo livello.
- **rnf-28** nessun dato personale sulla blockchain, solo indirizzi. **rnf-29** SBOM archiviata senza nomi o e-mail di persone. **rnf-30** componenti vulnerabili solo in progetti di test non esposti.
- **rnf-31** demone senza chiavi private. **rnf-32** Grype ≥ 0.115.0 e JDK 21. **rnf-33** contratto non aggiornabile. **rnf-34** misura del gas su grafi di 10, 50, 100, 200 componenti.

Fuori perimetro (non implementare): validazione schema (rf-01_02), errore su componenti senza purl (rf-01_03, basta l'avviso), SBOM esistente da parametro (rf-01_05), istruzioni di installazione Grype nel report (rf-02_04, ma un'azione correttiva nel messaggio la dai comunque per rnf-16), file di report (rf-03_05), skip (rf-04_02), goal di interrogazione (rf-04_06), unclaimed (rf-06_09), propagazione a più transazioni (rf-08_06), ripresa del demone (rf-09_04), aggiornamento del riferimento (rf-11_04), VEX e whitelist (ru-16), ordinamento per dipendenti (rf-15_02), GUI e portale (ru-17–19), rete a 4 nodi (rnf-08).

## 12. Piano di lavoro (oggi, in quest'ordine)

Usa la lista dei task per seguire l'avanzamento. Commit dopo ogni punto, messaggi in italiano.

1. **Ricognizione** (§2) e scheletro multi-modulo con enforcer Java 21, JaCoCo, profilo `it`. `mvn -B verify` verde a vuoto.
2. **Contratto** (già scritto in `src/smart-contract/`): leggilo, confrontalo con §5 e §11, completa solo ciò che manca ai Must, test Foundry di §5.4, `forge coverage` ≥ 80%, script di deploy e ruoli, wrapper web3j committato.
3. **Libreria — dominio, porte, fake, servizi** con test unitari (registrazione con lotti, interrogazione e stato, segnalazione, verifica, riscansione, ruoli).
4. **Libreria — adattatori**: `ClientRegistroWeb3j` (+ decodifica errori, controllo chainId, timeout), `ArchivioIpfs`, `ArchivioFileSystem`, `ScannerGrype`; IT con Anvil.
5. **Plugin**: `GeneratoreSbom`, `FlussoVerifica`, `VerificaMojo`, report; unit test con i fake. A questo punto la fetta verticale deve funzionare su `examples/vulnerabile-log4j`.
6. **Demone** con i due canali e test.
7. **Riscansione**: servizio + `RiscansionaMojo`.
8. **Esempi e `demo/demo.sh`**, IT con maven-invoker; esegui la demo fino in fondo.
8b. **Docker** (§3.1): Dockerfile, compose, `docker/esegui.sh`; esegui `immagini`, `test`, `it` e `demo` in Docker e correggi finché danno lo stesso esito del locale. Conviene impostare la configurazione da variabili d'ambiente già dai punti 4–5, così qui resta solo il contorno.
9. **Benchmark del gas** e `docs/gas/`.
10. **Copertura**: porta ogni modulo Java e i contratti ≥ 80% righe con test veri (non abbassare mai la soglia, non escludere classi per raggiungerla, tranne il wrapper generato).
11. **Documentazione**: README, note di implementazione, tracciabilità.
12. **Verifica finale** (§13).

## 13. Definizione di «finito»

- `forge build && forge test && forge coverage` verdi in `src/smart-contract/`, contratti ≥ 80% righe.
- `mvn -B clean verify` verde con le soglie JaCoCo attive; `mvn -B verify -Pit` verde con Anvil, Grype e IPFS attivi.
- `demo/demo.sh` termina con codice 0 e tutti i passi di §9.2 corrispondono all'atteso.
- **Con solo Docker**, da un clone pulito: `docker/esegui.sh immagini`, `grype-db`, `test`, `it`, `demo` terminano con codice 0 e danno gli stessi risultati dell'esecuzione locale. Dopo l'esecuzione nessun file del repo appartiene a root.
- `docs/tracciabilita.md` copre tutti i 61 rf Must e i 23 rnf Must.
- `git grep` non trova chiavi private (cerca `0x` seguito da 64 caratteri esadecimali al di fuori dei test che usano chiavi fittizie generate).
- Nessun TODO aperto su un requisito Must.

## 14. Regole per Claude Code

- Comandi locali: contratti `cd src/smart-contract && forge build && forge test -vv`; Java `mvn -B verify` (unit), `mvn -B verify -Pit` (integrazione); copertura `mvn -B verify jacoco:report` e `forge coverage --report summary`.
- Comandi Docker: `docker/esegui.sh <comando>` (tabella in §3.1). Ogni volta che aggiungi un tipo di test o un passo della demo, verifica che giri anche lì.
- Test prima dell'implementazione dove possibile (TDD, scelta del gruppo).
- Mai indebolire un test o una soglia per farli passare; se un requisito è irraggiungibile, scrivilo in `docs/note-implementazione.md` con il motivo.
- Mai committare chiavi, `.env`, cartelle `broadcast/` con chiavi, `out/` e `cache/` di Foundry, `target/`, `.docker-cache/`.
- Il `pom.xml` alla radice è un parent con `packaging=pom`: Maven non compila `src/` della radice, quindi `src/smart-contract/` convive con i moduli Java senza conflitti. Non spostarlo.
- Non aggiungere funzionalità fuori dalla §11.
- Messaggi a chi usa il sistema: italiano, causa + azione (rnf-16).
- Quando finisci, aggiorna questo file nella sezione «Stato» qui sotto.

## Stato

Aggiornato il 10/12/2026, a fine sessione. Tutti i punti 1–12 della §12 sono fatti, con un commit per punto sul branch `claude-dev`.

**Fatto**
- **Contratto** `src/smart-contract/BeGrapeLedger.sol`, quello del gruppo.
  - Due sole modifiche, motivate in `docs/note-implementazione.md` §2: pragma `^0.8.28` e `sbomRef` nell'evento.
  - Test: 34 per requisito (compresi i fuzz), 2 sugli script, 1 benchmark.
  - `forge coverage` al 100% di righe, contando anche gli script `Deploy` e `ConcediRuoli`.
- **Libreria `begrape-core`**:
  - dominio, porte, servizi e adattatori: web3j, IPFS, file system, Grype;
  - facciata `BeGrape` e CLI `StrumentoBeGrape`;
  - fake nel test-jar.
- **Plugin `begrape-maven-plugin`**: goal `verifica` e `riscansiona`; IT maven-invoker nel profilo `-Pit`, che coprono UN-02, la build che passa con log4j 2.17.1 e il confronto differenziale di rnf-05.
- **Demone `begrape-daemon`**: canali log e webhook, jar eseguibile, immagine Docker non root e senza chiavi.
- **Esempi** in `examples/`: la catena a 4 livelli e `vulnerabile-log4j`. `demo/demo.sh` esegue tutti e 9 i passi di §9.2, in locale e in Docker.
- **Docker**: `docker/esegui.sh` con `immagini`, `grype-db`, `test`, `it`, `demo` e `demone`, verificati anche su un clone pulito. Nessun file resta di root.
- **Misure**:
  - rnf-01: 7,8 s in locale, 10,3 s in Docker (limite 30 s);
  - gas: `docs/gas/misure.md`;
  - copertura JaCoCo: core 94,1%, plugin 97,1%, demone 82,1%.
- **Documentazione**: `README.md`, `docs/note-implementazione.md` e `docs/tracciabilita.md` (84 requisiti Must, generata da `docs/genera-tracciabilita.py`).

**Non fatto / limiti**: solo il perimetro Must. I limiti sono in `docs/note-implementazione.md` §5:
- falso positivo per versioni risolte in modo diverso da quelle registrate;
- id delle vulnerabilità ≤ 32 caratteri;
- elenco dei componenti letto dai log.

**Riprodurre**
```bash
cd src/smart-contract && forge test && cd ../..
mvn -B clean verify
mvn -B verify -Pit      # richiede Anvil con il registro a 0x5FbD…0aa3, Grype e IPFS
demo/demo.sh            # avvia da solo Anvil e IPFS (la porta 8545 deve essere libera)
# con solo Docker:
docker/esegui.sh immagini && docker/esegui.sh grype-db && docker/esegui.sh test && docker/esegui.sh it && docker/esegui.sh demo
```
