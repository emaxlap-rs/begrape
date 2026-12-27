#!/usr/bin/env python3
"""Genera docs/tracciabilita.md: requisito Must -> codice -> prove (test, controlli, misure, ispezioni).

I test si leggono dai sorgenti, non da un elenco scritto a mano:
- test Java: ogni @Tag("rf-XX_YY") o @Tag("rnf-XX") su un metodo di test o su una classe;
- test Foundry: ogni rf_XX_YY o rnf_XX nel nome (test_rf_13_01_rf_13_02_grantAndRevoke vale per due requisiti).

A mano, in REQUIREMENTS, ci sono descrizione, codice, note e limiti noti. Lo script controlla che
ogni riferimento esista; che la prova sia pertinente lo decide chi scrive e chi revisiona la tabella.
Lo script non esegue i test: la matrice dice quali prove esistono, non che siano passate.

Uso: python3 docs/generate-traceability.py
Se un requisito è scoperto o un riferimento non esiste termina con codice 1 e non scrive nulla.
"""
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUTPUT = ROOT / "docs" / "tracciabilita.md"
LEDGER = "begrape-ledger/src/BeGrapeLedger.sol"
INVOKER = "begrape-maven-plugin/src/it/"
# Requisiti Must in docs/34_Requisiti-Sistema_Lapenna_BeGrape.pdf
EXPECTED_MUST = {"rf": 61, "rnf": 23}
# Requisiti Should e Could dello stesso documento: un tag che non è né qui né in REQUIREMENTS è un errore
NON_MUST = set("""
    rf-01_02 rf-01_03 rf-01_05 rf-02_04 rf-03_05 rf-03_06 rf-04_02 rf-04_06 rf-06_09 rf-08_06 rf-09_04 rf-11_04 rf-12_04
    rf-14_02 rf-15_01 rf-15_02 rf-16_01 rf-16_02 rf-16_03 rf-16_04
    rnf-02 rnf-03 rnf-04 rnf-07 rnf-08 rnf-12 rnf-14 rnf-15 rnf-23 rnf-24 rnf-27
""".split())

VIOLATION = "violazione riprodotta"
TEST_GAP = "soddisfatto, test incompleti"
MEASURE_GAP = "limite della misura"

REQUIREMENT_ID = re.compile(r"rf-\d\d_\d\d|rnf-\d\d")
SOLIDITY_ID = re.compile(r"(?<![a-z])(?:rf_\d\d_\d\d|rnf_\d\d)(?!\d)")


@dataclass(frozen=True)
class Requirement:
    """Requisito Must.

    code, refs: riferimenti "Classe", "Classe.membro" oppure "percorso#testo", separati da spazi.
    checks: prove automatiche senza tag, nella forma "percorso#testo": progetti di maven-invoker o controlli della build.
    via: altri requisiti i cui test dimostrano anche questo.
    measure, inspection, manual: misura, ispezione del codice, verifica eseguita a mano; in refs i file relativi.
    limit, gap: tipo di limite (VIOLATION, TEST_GAP o MEASURE_GAP) e sua spiegazione.
    """
    id: str
    description: str
    code: str
    checks: str = ""
    via: str = ""
    measure: str = ""
    inspection: str = ""
    manual: str = ""
    refs: str = ""
    limit: str = ""
    gap: str = ""


R = Requirement
REQUIREMENTS = (
    # ru-01, ru-02, ru-03: SBOM, vulnerabilità, soglia
    R("rf-01_01", "SBOM CycloneDX 1.7 generata nella fase verify", "VerifyMojo.execute SbomGenerator.fromGraph SbomWriter.write",
      checks=INVOKER + "log4j-fixed/verify.groovy#bom.json"),
    R("rf-01_04", "componenti e dipendenze dirette ricavati dalla SBOM", "SbomReader.read SbomDocument.dependenciesOf"),
    R("rf-02_01", "stato nel registro di ogni componente della SBOM", "VerificationFlow.run QueryService.securityStatus"),
    R("rf-02_02", "scansione di tutti i componenti, registrati e non", "VerificationFlow.run GrypeScanner.scan"),
    R("rf-02_03", "senza Grype: solo registro ed elenco dei non analizzati", "VerificationFlow.run GrypeScanner.isAvailable"),
    R("rf-02_05", "identificativo, purl e gravità di ogni vulnerabilità", "GrypeOutputReader.vulnerabilities Vulnerability"),
    R("rf-02_06", "report nel log con componente, id, gravità e origine", "VerificationFlow.writeReport ReportLine.text"),
    R("rf-03_01", "soglia low, medium, high o critical; predefinita high", "PluginConfiguration.threshold Severity.isAtLeast"),
    R("rf-03_02", "build fallita se lo scanner trova gravità ≥ soglia", "VerificationFlow.run ReportLine.exceedsThreshold",
      checks=INVOKER + "log4j-vulnerable/verify.groovy#CVE-2021-44228"),
    R("rf-03_03", "build fallita se il registro indica gravità ≥ soglia", "VerificationFlow.run ReportLine.exceedsThreshold"),
    R("rf-03_04", "sotto la soglia la build prosegue", "VerificationFlow.run",
      checks=INVOKER + "log4j-fixed/invoker.properties#success"),
    # ru-04, ru-05: plugin e libreria
    R("rf-04_01", "verifica eseguita da mvn verify dopo la dichiarazione nel POM", "VerifyMojo.execute",
      checks=INVOKER + "log4j-fixed/invoker.properties#verify " + INVOKER + "log4j-vulnerable/invoker.properties#verify"),
    R("rf-04_03", "parametro mancante o errato: errore che lo nomina", "PluginConfiguration.resolve InvalidParameterException RescanMojo.execute"),
    R("rf-04_04", "registro irraggiungibile: build fallita o avviso", "VerificationFlow.run PluginConfiguration.failIfRegistryUnreachable",
      limit=VIOLATION,
      gap="per il registro il parametro vale solo nel controllo iniziale, l'unico caso coperto dai test. Se il registro cade mentre si leggono gli "
          "stati, la build fallisce anche con `failIfRegistryUnreachable=false`. Se cade dopo, durante registrazione e "
          "segnalazioni, la build prosegue con avvisi anche con `true`"),
    R("rf-04_05", "senza credenziali nessuna transazione", "VerificationFlow.run Web3jRegistryClient.credentialsFor MissingCredentialsException"),
    R("rf-05_01", "API Java per tutte le operazioni", "BeGrape"),
    R("rf-05_02", "libreria usabile senza Maven", "BeGrape.builder BeGrapeCli"),
    R("rf-05_03", "rifiuti del registro come eccezioni specifiche", "RevertDecoder.decode ComponentAlreadyRegisteredException "
      "DependencyNotRegisteredException UnauthorizedAccountException"),
    # ru-06: registrazione
    R("rf-06_01", "purl, licenza, registrante, data e dipendenze conservati", "BeGrapeLedger._register BeGrapeLedger.ComponentRegistered "
      "Web3jRegistryClient.component"),
    R("rf-06_02", "purl già presente rifiutato", "BeGrapeLedger.AlreadyRegistered RegistrationService.register"),
    R("rf-06_03", "dipendenza non registrata rifiutata", "BeGrapeLedger.DependencyNotRegistered"),
    R("rf-06_04", "ogni componente registrato dopo le sue dipendenze", "TopologicalSorter.sort RegistrationService.registerSbom"),
    R("rf-06_05", "SBOM archiviata fuori dalla blockchain", "IpfsArchive.store FileSystemArchive.store"),
    R("rf-06_06", "hash SHA-256 e riferimento della SBOM del progetto", "RegistrationService.registerSbom Sha256.sha256 BeGrapeLedger.sbomRef"),
    R("rf-06_07", "registrazione ripetuta senza duplicati", "BeGrapeLedger.registerBatch RegistrationService.registerSbom"),
    R("rf-06_08", "registrati tutti i componenti non presenti", "RegistrationService.registerSbom"),
    R("rf-06_10", "versioni SNAPSHOT escluse", "Purl.isSnapshot RegistrationService.selectComponents"),
    R("rf-06_11", "dipendenze registrate senza SBOM propria e riusate", "RegistrationRequest.dependency BeGrapeLedger.registerBatch"),
    R("rf-06_12", "build fallita: dipendenze registrate, progetto no", "VerificationFlow.run VerificationFlow.registerProject"),
    # ru-07: interrogazione
    R("rf-07_01", "dati di registrazione da un purl", "QueryService.component BeGrapeLedger.getComponent"),
    R("rf-07_02", "dipendenze dirette", "QueryService.directDependencies BeGrapeLedger.getDependencies", via="rf-07_07"),
    R("rf-07_03", "dipendenze transitive, ciascuna una volta", "QueryService.transitiveDependencies"),
    R("rf-07_04", "dipendenti diretti", "QueryService.directDependents BeGrapeLedger.getDependents"),
    R("rf-07_05", "dipendenti transitivi", "QueryService.transitiveDependents"),
    R("rf-07_06", "esito «non registrato»", "SecurityStatus.notRegistered BeGrapeLedger.isRegistered"),
    R("rf-07_07", "letture senza credenziali e senza scritture", "QueryService Web3jRegistryClient.ReadonlyTransactionManager"),
    # ru-08: segnalazione e propagazione
    R("rf-08_01", "segnalazione con identificativo e gravità", "ReportingService.report BeGrapeLedger.report"),
    R("rf-08_02", "componente segnalato vulnerabile", "QueryService.status BeGrapeLedger.isReported"),
    R("rf-08_03", "dipendenti diretti e transitivi colpiti", "QueryService.status BeGrapeLedger._propagate"),
    R("rf-08_04", "evento per il segnalato e per ogni colpito", "BeGrapeLedger.Alert BeGrapeLedger.VulnerabilityReported Web3jRegistryClient.alert",
      limit=VIOLATION,
      gap="il testo chiede quattro dati nell'evento; `Alert` ha solo l'hash del purl colpito e l'id della vulnerabilità. Purl "
          "d'origine e gravità sono in `VulnerabilityReported` della stessa transazione, il purl colpito in "
          "`ComponentRegistered`. La libreria li riunisce, quindi rf-09_02 è soddisfatto"),
    R("rf-08_05", "un solo evento per componente", "BeGrapeLedger._propagate BeGrapeLedger._seen"),
    R("rf-08_07", "segnalazione ripetuta senza secondo alert", "ReportingService.report BeGrapeLedger.AlreadyReported"),
    R("rf-08_08", "il plugin segnala le vulnerabilità trovate da Grype", "VerificationFlow.report"),
    R("rf-08_09", "componente registrato dopo la segnalazione colpito", "QueryService.status"),
    R("rf-08_10", "ritiro da parte del segnalatore, con traccia", "ReportingService.withdraw BeGrapeLedger.withdraw"),
    # ru-09, ru-10, ru-11: alert, stato, integrità
    R("rf-09_01", "sottoscrizione agli alert di un insieme di purl", "ReportingService.subscribe Web3jRegistryClient.subscribe"),
    R("rf-09_02", "alert con colpito, origine, id e gravità", "Alert Web3jRegistryClient.alert"),
    R("rf-09_03", "il demone inoltra gli alert al canale configurato", "NotificationDaemon.onAlert LogChannel.send WebhookChannel.send"),
    R("rf-10_01", "stato con i dettagli di ogni segnalazione e ritiro", "SecurityStatus VulnerabilityReport QueryService.status"),
    R("rf-11_01", "conforme solo se l'hash ricalcolato coincide", "IntegrityService.verify Sha256.sha256"),
    R("rf-11_02", "«non verificabile» distinto da «non conforme»", "IntegrityService.verify IntegrityOutcome.NOT_VERIFIABLE"),
    R("rf-11_03", "hash della SBOM non modificabile", "BeGrapeLedger._register"),
    # ru-12, ru-13, ru-14: accessi, ruoli, riscansione
    R("rf-12_01", "registrazione solo con il ruolo di registrante", "BeGrapeLedger.REGISTRANT_ROLE"),
    R("rf-12_02", "segnalazione solo con il ruolo di segnalatore", "BeGrapeLedger.REPORTER_ROLE"),
    R("rf-12_03", "ogni scrittura associata ad account e momento", "BeGrapeLedger.registeredAt BeGrapeLedger.reportedAt BeGrapeLedger.withdrawnAt",
      via="rf-06_01 rf-08_10 rf-13_01",
      limit=TEST_GAP,
      gap="`RoleGranted` e `RoleRevoked` riportano chi ha eseguito l'operazione e il blocco che li contiene ne fissa il momento: "
          "basta per il requisito, ma nessun test controlla la data e la libreria non la restituisce. L'aggiornamento del "
          "riferimento (rf-11_04, Could) non è implementato, quindi non c'è nulla da associare"),
    R("rf-13_01", "concessione di un ruolo", "RoleService.grant BeGrapeLedger.AccessControl"),
    R("rf-13_02", "revoca di un ruolo", "RoleService.revoke BeGrapeLedger.AccessControl"),
    R("rf-13_03", "ruoli gestiti solo dall'amministratore", "BeGrapeLedger.AccessControl"),
    R("rf-13_04", "chi distribuisce il contratto è il primo amministratore", "BeGrapeLedger.DEFAULT_ADMIN_ROLE begrape-ledger/script/Deploy.s.sol#BeGrapeLedger"),
    R("rf-13_05", "la revoca non altera le operazioni già eseguite", "RoleService.revoke BeGrapeLedger.AccessControl"),
    R("rf-14_01", "riscansione dei registrati e nuove segnalazioni", "RescanService.run RescanMojo.execute"),
    # Requisiti non funzionali
    R("rnf-01", "al massimo 30 s aggiunti con 100 componenti", "VerificationFlow.run",
      measure="3,1 s in locale e 3,4 s in Docker (27/12/2026)", refs="docs/requisiti-non-funzionali.md#Prestazioni",
      limit=MEASURE_GAP,
      gap="la misura non comprende la risoluzione delle dipendenze e la lettura delle licenze dai POM, che il plugin esegue"),
    R("rnf-05", "report con tutte le vulnerabilità di Grype", "GrypeOutputReader.vulnerabilities VerificationFlow.run",
      checks=INVOKER + "log4j-vulnerable/verify.groovy#rnf-05"),
    R("rnf-06", "attesa di registro e archivio interrotta dopo 30 s", "Web3jRegistryClient.isAvailable IpfsArchive.send PluginConfiguration.timeout",
      limit=VIOLATION,
      gap="con un nodo che non risponde l'attesa si ferma a 30 s, ma poi vale il limite di rf-04_04. Inoltre per il registro i 30 s "
          "valgono per ogni singola attesa di rete: una risposta che arriva a piccoli pezzi può durare di più, e dopo una caduta "
          "ogni segnalazione attende di nuovo. Per l'archivio il limite copre l'intera risposta"),
    R("rnf-09", "il registro cambia solo con il ruolo richiesto", "BeGrapeLedger.onlyRole", via="rf-12_01 rf-12_02 rf-13_03"),
    R("rnf-10", "chiavi solo da ambiente o file esterni, mai nei log", "PluginConfiguration.key",
      manual="la ricerca di 64 cifre esadecimali nel repository trova solo due hash SHA-256 dei test. Sono escluse le "
                 "librerie, tra cui `forge-std`, che contiene la chiave pubblica di prova di Anvil", refs="docs/requisiti-non-funzionali.md#private .gitignore#.env"),
    R("rnf-11", "versione di Grype e data della base dati nel report", "GrypeScanner.version GrypeScanner.databaseDate VerificationFlow.run"),
    R("rnf-13", "identificatori conformi a purl", "Purl.canonicalize Purl.isValid"),
    R("rnf-16", "errori con causa e azione correttiva", "BeGrapeException.correctiveAction RevertDecoder.decode"),
    R("rnf-17", "servizi e demone testabili senza componenti reali", "RegistryClient SbomArchive Scanner",
      inspection="i test dei servizi e `DaemonTest` usano solo i componenti finti di `testkit`",
      refs="begrape-core/src/test/java/it/team34/begrape/testkit/InMemoryRegistryClient.java#RegistryClient "
           "begrape-core/src/test/java/it/team34/begrape/testkit/InMemoryArchive.java#SbomArchive "
           "begrape-core/src/test/java/it/team34/begrape/testkit/FakeScanner.java#Scanner"),
    R("rnf-18", "adattatori sostituibili senza toccare i servizi", "BeGrape.Builder RegistryClient SbomArchive Scanner",
      inspection="le classi di `service` importano le interfacce e mai i package `registry`, `archive` o `scanner`",
      refs="RegistrationService.SbomArchive ReportingService.RegistryClient RescanService.Scanner"),
    R("rnf-19", "copertura di almeno l'80 % delle righe", "pom.xml#jacoco.threshold", checks="pom.xml#jacoco-maven-plugin",
      measure="libreria 94,4 %, plugin 96,1 %, demone 88,6 %, contratto 100 % (27/12/2026). JaCoCo impone la soglia ai soli "
              "moduli Java",
      refs="docs/requisiti-non-funzionali.md#Copertura docker/run.sh#coverage"),
    R("rnf-20", "Java 21 e build Maven", "pom.xml#maven.compiler.release", checks="pom.xml#requireJavaVersion",
      inspection="il POM compila per Java 21 e l'enforcer rifiuta JDK più vecchi; la CI esegue la build con l'immagine JDK 21",
      refs="docker/Dockerfile#temurin-21 .github/workflows/ci.yml#docker/run.sh"),
    R("rnf-21", "logica del registro in uno smart contract EVM", "BeGrapeLedger", via="rf-06_01 rf-08_01 rf-08_03 rf-08_10 rf-13_01",
      inspection="registrazione, segnalazione, propagazione, ritiro e ruoli sono nel contratto, compilato per la EVM `cancun`",
      refs="begrape-ledger/foundry.toml#cancun"),
    R("rnf-22", "Grype invocato come processo esterno", "GrypeScanner.ProcessBuilder"),
    R("rnf-25", "solo rete EVM locale", "Web3jRegistryClient.checkChainId NetworkNotAllowedException begrape-ledger/script/Deploy.s.sol#31337 "
      "begrape-ledger/script/GrantRoles.s.sol#31337"),
    R("rnf-26", "SBOM leggibile da macchina con le dipendenze dirette", "SbomWriter.write SbomGenerator.fromGraph", via="rf-01_04"),
    R("rnf-28", "nessun dato personale sulla blockchain", "BeGrapeLedger.Component BeGrapeLedger.ComponentRegistered",
      inspection="dei soggetti il contratto conserva solo l'indirizzo; il resto sono purl, licenze, hash, riferimenti, id, gravità e date",
      refs=LEDGER + "#registrant " + LEDGER + "#reporter",
      limit=VIOLATION,
      gap="solo con l'archivio `file:`: il riferimento scritto nell'evento è il percorso assoluto del file e può contenere il nome "
          "dell'utente del computer, senza possibilità di cancellarlo. Con IPFS, il predefinito, il riferimento è un CID"),
    R("rnf-29", "nessun nome o e-mail nella SBOM archiviata", "SbomWriter.write SbomGenerator.fromGraph"),
    R("rnf-30", "componenti vulnerabili solo in progetti di test", "examples/vulnerable-log4j/pom.xml#2.14.1 " + INVOKER + "log4j-vulnerable/pom.xml#2.14.1",
      inspection="log4j-core 2.14.1 è dichiarato solo in questi due progetti, entrambi esclusi da install e deploy",
      refs="examples/vulnerable-log4j/pom.xml#maven.deploy.skip " + INVOKER + "log4j-vulnerable/pom.xml#maven.deploy.skip"),
    R("rnf-31", "demone senza chiavi private", "DaemonConfiguration.rejectKeys Main.start"),
    R("rnf-32", "Grype 0.115.0 o successivo e JDK 21", "GrypeScanner.MINIMUM_VERSION pom.xml#requireJavaVersion",
      inspection="l'immagine di sviluppo usa JDK 21 e Grype 0.122.1",
      manual="`RealGrypeScannerTest` e `PerformanceIT` superati con Grype 0.115.0, Maven 3.10.3 e JDK 21 (27/12/2026)", refs="docker/Dockerfile#temurin-21 docker/Dockerfile#v0.122.1"),
    R("rnf-33", "contratto non aggiornabile", "BeGrapeLedger", via="rf-11_03",
      inspection="in `begrape-ledger/src` non ci sono proxy, `delegatecall` o `selfdestruct`", refs=LEDGER + "#contract"),
    R("rnf-34", "gas misurato su 10, 50, 100 e 200 componenti", "begrape-ledger/test/GasBenchmark.t.sol#_measure begrape-ledger/script/gas-table.sh#misure.csv",
      measure="risultati in `gas/misure.md`", refs="docs/gas/misure.md#propagazione docs/gas/misure.csv#dag"),
)


@dataclass(frozen=True, order=True)
class Test:
    """Test trovato nei sorgenti; name è vuoto se il tag vale per l'intera classe."""
    path: str
    name: str
    condition: str


errors = []

STRINGS_AND_COMMENTS = re.compile(
    r'"""(?:\\.|[^\\])*?"""|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|//[^\n]*|/\*.*?\*/', re.S)


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


def without_comments(source, drop_string=lambda text: False):
    """Toglie i commenti e svuota le stringhe scelte da drop_string: un @Tag scritto lì non è una prova."""
    return STRINGS_AND_COMMENTS.sub(
        lambda m: " " if m[0].startswith("/") else '""' if drop_string(m[0]) else m[0], source)


def files(pattern):
    """Percorsi relativi in ordine fisso, senza cartelle di build e librerie di terze parti."""
    found = (p.relative_to(ROOT) for p in ROOT.glob(pattern) if p.is_file())
    return sorted(p.as_posix() for p in found if not {"target", "lib", "out", "cache"} & set(p.parts))


# --- lettura dei test ---

ANNOTATION = r'@\w+(?:\s*\((?:[^()"]|"(?:\\.|[^"\\])*"|\((?:[^()"]|"(?:\\.|[^"\\])*")*\))*\))?'
ANNOTATED = re.compile(
    rf"(?P<annotations>(?:{ANNOTATION}\s*)+)"
    r"(?:(?:public|protected|private|static|final|abstract)\s+)*"
    r"(?:(?:class|record|interface|enum)\s+(?P<type>\w+)|[\w.<>\[\], ?]+?\s(?P<method>\w+)\s*\()")
TAG = re.compile(r'@Tag\s*\(\s*(?:value\s*=\s*)?"([^"]*)"\s*\)')
TEST_ANNOTATION = re.compile(r"@(?:Test|ParameterizedTest|RepeatedTest|TestFactory|TestTemplate)\b")
ENVIRONMENT = re.compile(r"\bAnvilNode\.start\(|\bAssumptions\.")


def add(tests, requirement, test):
    tests.setdefault(requirement, set()).add(test)


def java_tests(tests):
    for path in files("begrape-*/src/test/java/**/*.java"):
        source = without_comments(read(path), lambda text: text.startswith('"""') or "@" in text)
        matches = [m for m in ANNOTATED.finditer(source) if m["type"] or m["method"]]
        integration = path.endswith(("IT.java", "AnvilTest.java"))
        shared_node = "@BeforeAll" in source and ENVIRONMENT.search(source)
        has_tests = any(TEST_ANNOTATION.search(m["annotations"]) for m in matches)
        read_tags = 0
        class_disabled = False
        for i, m in enumerate(matches):
            tags = TAG.findall(m["annotations"])
            read_tags += len(tags)
            is_test = has_tests if m["type"] else TEST_ANNOTATION.search(m["annotations"])
            disabled = re.search(r"@Disabled\b", m["annotations"])
            class_disabled = class_disabled or bool(m["type"] and disabled)
            if not is_test or disabled or class_disabled:
                continue
            end = matches[i + 1].start() if i + 1 < len(matches) else len(source)
            if integration:
                condition = "it"
            elif m["method"] and (shared_node or ENVIRONMENT.search(source, m.end(), end)):
                condition = "ambiente"
            else:
                condition = ""
            for tag in tags:
                if re.match(r"rn?f", tag) and not REQUIREMENT_ID.fullmatch(tag):
                    errors.append(f"{path}: tag malformato {tag!r}")
                add(tests, tag, Test(path, m["method"] or "", condition))
        # se una nuova forma di annotazione sfugge alla lettura, meglio fermarsi che perdere una prova
        written_tags = len(re.findall(r"@Tag\b", source))
        if read_tags != written_tags:
            errors.append(f"{path}: letti {read_tags} @Tag su {written_tags}")


def foundry_tests(tests):
    for path in files("begrape-ledger/test/**/*.t.sol"):
        for name in re.findall(r"\bfunction\s+(test\w*)\s*\(", without_comments(read(path), lambda text: True)):
            if re.search(r"rn?f_?\d", SOLIDITY_ID.sub("", name)):
                errors.append(f"{path}: requisito malformato nel nome {name}")
            for found in SOLIDITY_ID.findall(name):
                condition = "gas" if path.endswith("GasBenchmark.t.sol") else ""
                add(tests, found.replace("_", "-", 1), Test(path, name, condition))


# --- riferimenti al codice ---

def source_index():
    """Nome del tipo -> percorso, per il codice Java scritto dal gruppo e per il contratto."""
    index = {"BeGrapeLedger": LEDGER}
    for path in files("begrape-*/src/main/java/**/*.java"):
        if "/registry/contract/" in path:  # wrapper generato da web3j
            continue
        name = Path(path).stem
        if name in index:
            errors.append(f"nome di classe ambiguo: {name}")
        index[name] = path
    return index


def link(path, label):
    target = path.removeprefix("docs/") if path.startswith("docs/") else "../" + path
    return f"[`{label}`]({target})"


def reference(ref, index, requirement):
    """Controlla che il riferimento esista e restituisce il collegamento Markdown."""
    if "#" in ref:
        path, text = ref.split("#", 1)
        label, pattern = path, re.escape(text)
    else:
        type_name, _, member = ref.partition(".")
        path, label = index.get(type_name, ""), ref
        pattern = rf"\b{re.escape(member or type_name)}\b"
    if not path or not (ROOT / path).is_file():
        errors.append(f"{requirement}: il riferimento {ref} non esiste")
        return ""
    source = read(path)
    if path.endswith((".java", ".sol")):
        source = without_comments(source)
    if not re.search(pattern, source):
        errors.append(f"{requirement}: {ref} non si trova in {path}")
    return link(path, label)


def references(refs, index, requirement):
    return list(dict.fromkeys(reference(r, index, requirement) for r in refs.split()))


# --- scrittura ---

def tests_text(found):
    """Una voce per file di test, con i nomi dei metodi."""
    by_file = {}
    for t in sorted(found):
        by_file.setdefault(t.path, []).append(t)
    entries = []
    for path, group in by_file.items():
        names = ", ".join((f"`{t.name}`" if t.name else "intera classe") + (f" ({t.condition})" if t.condition else "") for t in group)
        entries.append(f"{link(path, Path(path).name.removesuffix('.java'))}: {names}")
    return entries


def row(r, tests, index):
    code = "<br>".join(references(r.code, index, r.id))
    evidence = tests_text(tests.get(r.id, ()))
    invoker = " ".join(c for c in r.checks.split() if c.startswith(INVOKER))
    build = " ".join(c for c in r.checks.split() if not c.startswith(INVOKER))
    evidence += [f"{c} (it)" for c in references(invoker, index, r.id)]
    if r.via:
        for other in r.via.split():
            if not tests.get(other):
                errors.append(f"{r.id}: {other} non ha test")
        evidence.append("test di " + ", ".join(r.via.split()))
    kinds = ["test"] if evidence else []
    if build:
        kinds.append("controllo della build")
        evidence.append("Controllo della build: " + ", ".join(references(build, index, r.id)))
    notes = [(kind, text) for kind, text in (("misura", r.measure), ("ispezione", r.inspection), ("verifica manuale", r.manual)) if text]
    for kind, text in notes:
        kinds.append(kind)
        evidence.append(f"{kind.capitalize()}: {text}")
    if notes:
        if not r.refs:
            errors.append(f"{r.id}: la nota non indica i file relativi")
        evidence.append("File: " + ", ".join(references(r.refs, index, r.id)))
    if not evidence:
        errors.append(f"{r.id}: requisito senza prove")
    if bool(r.gap) != bool(r.limit):
        errors.append(f"{r.id}: limit e gap vanno indicati insieme")
    kind = " + ".join(kinds) + (" (con limiti)" if r.gap else "")
    return " + ".join(kinds), f"| {r.id} | {r.description} | {code} | {'<br>'.join(evidence)} | {kind} |"


def main():
    ids = [r.id for r in REQUIREMENTS]
    for requirement in sorted({i for i in ids if ids.count(i) > 1}):
        errors.append(f"{requirement}: requisito ripetuto")
    for prefix, expected in EXPECTED_MUST.items():
        count = sum(i.startswith(prefix + "-") for i in ids)
        if count != expected:
            errors.append(f"requisiti {prefix}: {count} invece di {expected}")

    tests = {}
    java_tests(tests)
    foundry_tests(tests)
    for tag in sorted(t for t in tests if re.match(r"rn?f", t) and t not in NON_MUST and t not in ids):
        errors.append(f"{tag}: requisito inesistente, usato in " + ", ".join(sorted({t.path for t in tests[tag]})))
    for requirement in sorted(NON_MUST & set(ids)):
        errors.append(f"{requirement}: non è un requisito Must")
    index = source_index()
    rows = {r.id: row(r, tests, index) for r in REQUIREMENTS}
    if errors:
        sys.exit("Matrice non generata:\n- " + "\n- ".join(errors))

    kinds = Counter(k for k, _ in rows.values())
    summary = "\n".join(f"| {k} | {n} |" for k, n in sorted(kinds.items(), key=lambda item: (-item[1], item[0])))
    gaps = [r for r in REQUIREMENTS if r.gap]
    header = "| Requisito | Descrizione | Codice | Prova | Tipo |\n|---|---|---|---|---|"

    def table(prefix):
        return "\n".join([header] + [rows[i][1] for i in ids if i.startswith(prefix)])

    OUTPUT.write_text(f"""# Tracciabilità dei requisiti Must

Generato da `docs/generate-traceability.py`: non modificare a mano. Per aggiornarlo:

```bash
python3 docs/generate-traceability.py
```

I requisiti Must sono {len(ids)}: {EXPECTED_MUST['rf']} funzionali e {EXPECTED_MUST['rnf']} non funzionali. Ognuno ha almeno una prova;
{len(gaps)} hanno un limite noto, descritto più avanti.

| Tipo di prova | Requisiti |
|---|---:|
{summary}

- **test**: test automatico JUnit, Foundry o maven-invoker;
- **controllo della build**: regola che fa fallire `mvn verify`, senza un test proprio;
- **misura**: valore misurato e riportato nei documenti;
- **ispezione**: lettura del codice o della configurazione;
- **verifica manuale**: comando o prova eseguiti a mano, che la CI non ripete.

Misure e verifiche manuali valgono come note d'ispezione.

La matrice dice quali prove esistono, non che siano passate: lo script legge i sorgenti e non esegue i test. I test Java
si riconoscono dai `@Tag`, quelli Foundry dal requisito nel nome.

Accanto a un test può comparire una condizione:

- **it**: gira solo con `mvn verify -Pit` o `docker/run.sh it`, non nella CI;
- **ambiente**: usa Anvil o Grype reali e viene saltato se mancano;
- **gas**: gira solo con `docker/run.sh gas`, non nella CI.

## Requisiti con limiti

- **{VIOLATION}**: in almeno un caso il sistema non fa ciò che chiede il testo; il caso è stato provato il 27/12/2026;
- **{TEST_GAP}**: il sistema fa ciò che chiede il testo, ma i test non lo controllano tutto;
- **{MEASURE_GAP}**: la misura rispetta il limite, ma non comprende tutto ciò che il testo considera.

I casi sono spiegati in [`note-implementazione.md`](note-implementazione.md), sezione 7.

| Requisito | Tipo di limite | Spiegazione |
|---|---|---|
{chr(10).join(f"| {r.id} | {r.limit} | {r.gap} |" for r in gaps)}

## Requisiti funzionali

{table("rf-")}

## Requisiti non funzionali

{table("rnf-")}
""", encoding="utf-8", newline="\n")
    ignored = sorted(t for t in tests if t not in ids)
    print(f"Scritto {OUTPUT.relative_to(ROOT)}: {len(ids)} requisiti, {len(gaps)} con limiti")
    if ignored:
        print("Tag di requisiti non Must, ignorati: " + ", ".join(ignored))


if __name__ == "__main__":
    main()
