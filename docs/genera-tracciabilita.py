#!/usr/bin/env python3
"""Genera docs/tracciabilita.md: requisito Must -> codice -> test.
I test si leggono dai @Tag("rf-XX_YY") dei test Java e dai nomi test_rf_XX_YY_* dei test Foundry.
Uso: python3 docs/genera-tracciabilita.py (dalla radice del repository)."""
import glob, re, sys

C, P, D, L = "BeGrapeLedger.sol", "plugin/", "demone/", "core/"
REQ = {  # id: (descrizione, codice, test o verifica aggiuntivi)
 "rf-01_01": ("SBOM CycloneDX 1.7 nella fase verify", "plugin/GeneratoreSbom, VerificaMojo", ""),
 "rf-01_04": ("componenti e dipendenze dirette dalla SBOM", "core/sbom/LettoreSbom, plugin/GeneratoreSbom", ""),
 "rf-02_01": ("per ogni componente: registrato? stato", "plugin/FlussoVerifica, core/ServizioInterrogazione.statoSicurezza", ""),
 "rf-02_02": ("Grype su tutti i componenti", "plugin/FlussoVerifica, core/scanner/ScannerGrype", ""),
 "rf-02_03": ("senza Grype: registro + non analizzati", "plugin/FlussoVerifica", ""),
 "rf-02_05": ("id, purl, gravità per vulnerabilità", "core/scanner/LettoreReportGrype", ""),
 "rf-02_06": ("report nel log con origine", "plugin/RigaReport, FlussoVerifica", ""),
 "rf-03_01": ("soglia, predefinita high", "plugin/Configurazione", ""),
 "rf-03_02": ("fallisce su vulnerabilità dello scanner ≥ soglia", "plugin/FlussoVerifica", "IT invoker log4j-vulnerabile"),
 "rf-03_03": ("fallisce su registro vulnerabile/colpito ≥ soglia", "plugin/FlussoVerifica", "demo passo 6"),
 "rf-03_04": ("altrimenti la build prosegue", "plugin/FlussoVerifica", "IT invoker log4j-corretto"),
 "rf-04_01": ("basta dichiararlo nel pom", "plugin/VerificaMojo (@Mojo defaultPhase VERIFY)", "IT invoker, demo"),
 "rf-04_03": ("parametro errato → nome del parametro", "plugin/Configurazione, ParametroNonValidoException", ""),
 "rf-04_04": ("registro irraggiungibile: fallisce o avvisa", "plugin/FlussoVerifica", ""),
 "rf-04_05": ("senza credenziali nessuna transazione", "core/ClientRegistroWeb3j, plugin/FlussoVerifica", ""),
 "rf-05_01": ("API Java", "core/BeGrape", ""),
 "rf-05_02": ("usabile senza Maven", "core/BeGrape, cli/StrumentoBeGrape", ""),
 "rf-05_03": ("rifiuti del registro come eccezioni", "core/registro/DecodificatoreErrori, errori/", ""),
 "rf-06_01": ("purl, licenza, registrante, data, dipendenze", C + " register; core/ClientRegistroWeb3j", ""),
 "rf-06_02": ("rifiuta purl già presente", C + " AlreadyRegistered; core/ServizioRegistrazione.registra", ""),
 "rf-06_03": ("rifiuta dipendenza non registrata", C + " DependencyNotRegistered", ""),
 "rf-06_04": ("ordine topologico", "core/sbom/OrdinatoreTopologico", ""),
 "rf-06_05": ("SBOM fuori catena", "core/archivio/ArchivioIpfs, ArchivioFileSystem", ""),
 "rf-06_06": ("hash SHA-256 e riferimento del progetto", C + " sbomHash/sbomRef; core/ServizioRegistrazione", ""),
 "rf-06_07": ("ripetere non crea duplicati", C + " registerBatch", ""),
 "rf-06_08": ("registra ogni componente non presente", "core/ServizioRegistrazione", ""),
 "rf-06_10": ("niente SNAPSHOT", "core/dominio/Purl.snapshot, ServizioRegistrazione", ""),
 "rf-06_11": ("dipendenze senza SBOM, riusate", C + " registerBatch; ServizioRegistrazione", ""),
 "rf-06_12": ("progetto non registrato se la build fallisce", "plugin/FlussoVerifica", ""),
 "rf-07_01": ("dati di registrazione da purl", "core/ServizioInterrogazione.componente", ""),
 "rf-07_02": ("dipendenze dirette", C + " getDependencies; ServizioInterrogazione", ""),
 "rf-07_03": ("dipendenze transitive", "core/ServizioInterrogazione.dipendenzeTransitive", ""),
 "rf-07_04": ("dipendenti diretti", C + " getDependents; ServizioInterrogazione", ""),
 "rf-07_05": ("dipendenti transitivi", "core/ServizioInterrogazione.dipendentiTransitivi", ""),
 "rf-07_06": ("esito non registrato", C + " isRegistered; StatoSicurezza.NON_REGISTRATO", ""),
 "rf-07_07": ("letture senza credenziali", C + " (view senza ruolo); ReadonlyTransactionManager", ""),
 "rf-08_01": ("segnalazione low–critical", C + " report; core/ServizioSegnalazione", ""),
 "rf-08_02": ("componente segnalato vulnerabile", "core/ServizioInterrogazione.statoSicurezza", ""),
 "rf-08_03": ("dipendenti colpiti", C + " _propagate", ""),
 "rf-08_04": ("evento per segnalato e colpiti", C + " Alert; ClientRegistroWeb3j.alert", ""),
 "rf-08_05": ("un solo evento per componente", C + " _seen (transient storage)", ""),
 "rf-08_07": ("niente secondo alert", C + " AlreadyReported; ServizioSegnalazione", ""),
 "rf-08_08": ("il plugin segnala ciò che trova Grype", "plugin/FlussoVerifica", ""),
 "rf-08_09": ("registrato dopo la segnalazione → colpito", "core/ServizioInterrogazione (stato in lettura)", ""),
 "rf-08_10": ("ritiro con traccia", C + " withdraw; ServizioSegnalazione.ritira", "demo passo 7"),
 "rf-09_01": ("sottoscrizione per purl", "core/ClientRegistroWeb3j.sottoscrivi", ""),
 "rf-09_02": ("consegna colpito, origine, id, gravità", "core/dominio/Alert, ClientRegistroWeb3j.alert", ""),
 "rf-09_03": ("demone inoltra al canale", "demone/DemoneNotifica, CanaleLog, CanaleWebhook", "demo passo 5"),
 "rf-10_01": ("stato con dettagli delle segnalazioni", "core/dominio/StatoSicurezza, Segnalazione", ""),
 "rf-11_01": ("verifica hash della SBOM", "core/ServizioVerificaIntegrita", "demo passo 8"),
 "rf-11_02": ("non verificabile distinto", "core/dominio/EsitoVerifica", ""),
 "rf-11_03": ("hash non modificabile", C + " (nessun setter)", ""),
 "rf-12_01": ("registrazione solo con ruolo", C + " onlyRole(REGISTRANT_ROLE)", ""),
 "rf-12_02": ("segnalazione solo con ruolo", C + " onlyRole(REPORTER_ROLE)", ""),
 "rf-12_03": ("scrittura associata ad account e momento", C + " eventi con indirizzo; registeredAt/reportedAt", ""),
 "rf-13_01": ("concessione ruoli", "OZ AccessControl.grantRole; core/ServizioRuoli", ""),
 "rf-13_02": ("revoca ruoli", "OZ AccessControl.revokeRole; core/ServizioRuoli", ""),
 "rf-13_03": ("solo l'amministratore", "OZ AccessControl", ""),
 "rf-13_04": ("deployer primo amministratore", C + " costruttore; script/Deploy.s.sol", ""),
 "rf-13_05": ("revoca non altera il passato", C, ""),
 "rf-14_01": ("riscansione", "core/ServizioRiscansione, plugin/RiscansionaMojo", ""),
 "rnf-01": ("≤ 30 s con 100 componenti", "plugin/FlussoVerifica", "PrestazioniIT: 7,8 s locale, 10,3 s Docker"),
 "rnf-05": ("report con tutte le vulnerabilità di Grype", "plugin/FlussoVerifica", "IT invoker log4j-vulnerabile/verify.groovy (confronto differenziale)"),
 "rnf-06": ("timeout 30 s", "core/ClientRegistroWeb3j, ArchivioIpfs", ""),
 "rnf-09": ("stato cambia solo con il ruolo richiesto", C + " onlyRole su ogni scrittura", "test di rf-12_01, rf-12_02, rf-13_03"),
 "rnf-10": ("chiavi solo da env o file esterni", "plugin/Configurazione", ""),
 "rnf-11": ("versione e data della base dati di Grype", "core/scanner/ScannerGrype, plugin/FlussoVerifica", ""),
 "rnf-13": ("identificatori purl", "core/dominio/Purl (packageurl-java)", ""),
 "rnf-16": ("causa + azione correttiva", "core/errori/BeGrapeException", ""),
 "rnf-17": ("testabili senza componenti reali", "core test-jar testkit/ (fake)", "tutti i test di servizi, plugin e demone"),
 "rnf-18": ("sostituibilità degli adattatori", "core/porte/", ""),
 "rnf-19": ("copertura ≥ 80%", "pom.xml (jacoco:check 0,80 per modulo)", "mvn verify; forge coverage 100%"),
 "rnf-20": ("Java 21 + Maven", "pom.xml (enforcer [21,), release 21)", "verificato dalla build"),
 "rnf-21": ("smart contract EVM", C, "tutti i test Foundry"),
 "rnf-22": ("Grype processo esterno", "core/scanner/ScannerGrype (ProcessBuilder)", ""),
 "rnf-25": ("solo rete locale", "core/ClientRegistroWeb3j (chainId 31337), script/*.s.sol", ""),
 "rnf-26": ("SBOM leggibile da macchina", "plugin/GeneratoreSbom (CycloneDX JSON)", ""),
 "rnf-28": ("nessun dato personale on-chain", C, "ispezione: lo storage contiene solo indirizzi, hash, date; i purl sono di componenti"),
 "rnf-29": ("SBOM senza dati personali", "plugin/GeneratoreSbom", ""),
 "rnf-30": ("componenti vulnerabili solo in progetti di test", "examples/, begrape-maven-plugin/src/it/", "ispezione: maven.deploy.skip in ogni esempio; nessuna pubblicazione di immagini o artefatti"),
 "rnf-31": ("demone senza chiavi", "demone/ConfigurazioneDemone, docker/Dockerfile.demone", ""),
 "rnf-32": ("Grype ≥ 0.115.0 e JDK 21", "core/scanner/ScannerGrype.VERSIONE_MINIMA; enforcer", ""),
 "rnf-33": ("contratto non aggiornabile", C, "ispezione: niente proxy, delegatecall, selfdestruct; test rf-11_03"),
 "rnf-34": ("misura del gas", "test/GasBenchmark.t.sol", "docs/gas/misure.md"),
}

test = {}
for f in glob.glob("**/src/test/java/**/*.java", recursive=True):
    nome = f.rsplit("/", 1)[1][:-5]
    for t in re.findall(r'@Tag\("(rn?f-\d\d(?:_\d\d)?)"\)', open(f, encoding="utf-8").read()):
        test.setdefault(t, set()).add(nome)
for f in glob.glob("src/smart-contract/test/*.sol"):
    for nome, tipo, a, b in re.findall(r"function (test\w*?_(rn?f)_(\d\d)(?:_(\d\d))?_\w*)\(", open(f, encoding="utf-8").read()):
        test.setdefault(f"{tipo}-{a}" + (f"_{b}" if b else ""), set()).add(nome)

righe, scoperti = [], []
for r, (desc, codice, extra) in REQ.items():
    t = sorted(test.get(r, ()))
    voce = ", ".join(f"`{x}`" for x in t)
    if extra:
        voce = (voce + "; " if voce else "") + extra
    if not voce:
        scoperti.append(r)
    righe.append(f"| {r} | {desc} | {codice} | {voce} |")
if scoperti:
    sys.exit(f"requisiti senza test né motivazione: {scoperti}")
with open("docs/tracciabilita.md", "w", encoding="utf-8") as out:
    out.write("# Tracciabilità dei requisiti Must\n\n"
              "Generato da `docs/genera-tracciabilita.py` leggendo i `@Tag` dei test Java e i nomi `test_rf_*`/`test_rnf_*` "
              f"dei test Foundry. {sum(r.startswith('rf') for r in REQ)} requisiti funzionali e "
              f"{sum(r.startswith('rnf') for r in REQ)} non funzionali Must, tutti con almeno un test o una verifica motivata.\n\n"
              "Percorsi del codice: `core/` = `begrape-core/.../begrape/`, `plugin/` = `begrape-maven-plugin/.../plugin/`, "
              "`demone/` = `begrape-daemon/.../demone/`, `BeGrapeLedger.sol` = `src/smart-contract/`.\n\n"
              "| Requisito | Descrizione | Codice | Test / verifica |\n|---|---|---|---|\n" + "\n".join(righe) + "\n")
print(f"scritto docs/tracciabilita.md: {len(REQ)} requisiti")
