package it.team34.begrape.plugin;

import it.team34.begrape.errors.RegistryUnreachableException;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.SbomArchive;
import it.team34.begrape.interfaces.Scanner;
import it.team34.begrape.sbom.SbomWriter;
import it.team34.begrape.sbom.Sha256;
import it.team34.begrape.testkit.FakeScanner;
import it.team34.begrape.testkit.InMemoryArchive;
import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class VerificationFlowTest {

    static final String APP = "pkg:maven/it.team34/app-a@1.0.0?type=jar";
    static final String OTHER_APP = "pkg:maven/it.team34/app-a@2.0.0?type=jar";
    static final String B = "pkg:maven/it.team34/level-b@1.0.0?type=jar";
    static final String LOG = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar";
    // chiavi fittizie generate per il test: non corrispondono a nessun account reale
    static final String REGISTRANT_KEY = "0x" + "1a".repeat(32);
    static final String REPORTER_KEY = "0x" + "2b".repeat(32);
    static final String REGISTRANT = "0xregistrant";
    static final String REPORTER = "0xreporter";

    final InMemoryRegistryClient registry = new InMemoryRegistryClient()
            .withRole(Role.REGISTRANT, REGISTRANT).withRole(Role.REPORTER, REPORTER);
    final InMemoryArchive archive = new InMemoryArchive();
    FakeScanner scanner = new FakeScanner();
    final List<String> info = new ArrayList<>();
    final List<String> warnings = new ArrayList<>();
    /** File della SBOM passato all'ultima esecuzione: rigenerarlo darebbe byte diversi, perché contiene la data. */
    byte[] sbomFile;

    final AdapterFactory factory = new AdapterFactory() {
        @Override
        public RegistryClient registry(Optional<String> key) {
            return registry.view(key.map(k -> k.equals(REGISTRANT_KEY) ? REGISTRANT : REPORTER).orElse(null));
        }

        @Override
        public SbomArchive archive() {
            return archive;
        }

        @Override
        public Scanner scanner() {
            return scanner;
        }
    };

    static SbomDocument sbom(String project) {
        Map<String, String> licenses = new LinkedHashMap<>();
        licenses.put(project, "Apache-2.0");
        licenses.put(B, "MIT");
        licenses.put(LOG, "Apache-2.0");
        return new SbomDocument(Optional.of(project), licenses, Map.of(project, List.of(B), B, List.of(LOG)));
    }

    PluginConfiguration config(Severity threshold, boolean fail, Optional<String> registrantKey, Optional<String> reporterKey) {
        return new PluginConfiguration(threshold, "http://nodo", "0x5FbDB2315678afecb367f032d93F642f64180aa3", fail, "grype",
                "http://ipfs", Duration.ofSeconds(30), registrantKey, reporterKey);
    }

    VerificationFlow.Outcome run(PluginConfiguration c, SbomDocument s) {
        return run(c, factory, s);
    }

    VerificationFlow.Outcome run(PluginConfiguration c, AdapterFactory f, SbomDocument s) {
        sbomFile = SbomWriter.write(s);
        return new VerificationFlow(c, f, new Output() {
            @Override
            public void info(String message) {
                info.add(message);
            }

            @Override
            public void warning(String message) {
                warnings.add(message);
            }
        }).run(s, sbomFile);
    }

    String log() {
        return String.join("\n", info) + "\n" + String.join("\n", warnings);
    }

    @Test
    @Tag("rf-03_02")
    @Tag("rf-02_02")
    @Tag("rf-02_05")
    @Tag("rf-02_06")
    @Tag("rnf-11")
    @DisplayName("rf-02_02 rf-02_05 rf-02_06 rf-03_02 rnf-11 lo scanner trova una critical: la build fallisce, report completo")
    void scannerAboveThreshold() {
        // la critical è l'ultima e le low non sono in ordine di componente: l'ordine del report non viene dallo scanner
        scanner.with(LOG, "CVE-2", Severity.LOW).with(B, "CVE-1", Severity.LOW).with(LOG, "CVE-2021-44228", Severity.CRITICAL);
        var e = run(config(Severity.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP));
        assertThat(e.failed()).isTrue();
        assertThat(e.summary()).startsWith("1 vulnerabilità con gravità ≥ high")
                .contains("CVE-2021-44228").contains("Azione:").contains("begrape.threshold");
        assertThat(scanner.lastSbom().purl()).as("tutti i componenti, registrati e non").containsExactlyInAnyOrder(APP, B, LOG);
        assertThat(log()).contains("Grype 0.115.0-fake").contains("2026-12-01").contains("[critical  ] CVE-2021-44228 " + LOG + " origine=scanner");
        assertThat(e.lines()).extracting(ReportLine::id).as("ordine per gravità decrescente, poi per componente")
                .containsExactly("CVE-2021-44228", "CVE-1", "CVE-2");
        assertThat(warnings).as("solo le righe oltre soglia sono avvisi")
                .containsExactly("  [critical  ] CVE-2021-44228 " + LOG + " origine=scanner");
        assertThat(info).contains("BeGrape - report di sicurezza (soglia high)",
                "Registro: http://nodo 0x5FbDB2315678afecb367f032d93F642f64180aa3",
                "Componenti non registrati nel registro (3):", "  " + APP, "  " + B, "  " + LOG);
        assertThat(e.notRegistered()).containsExactlyInAnyOrder(APP, B, LOG);
    }

    @Test
    @Tag("rf-03_01")
    @Tag("rf-03_04")
    @DisplayName("rf-03_01 rf-03_04 sotto la soglia la build prosegue; con soglia low la stessa SBOM fallisce")
    void thresholds() {
        scanner.with(B, "CVE-1", Severity.MEDIUM).with(B, "CVE-2", Severity.NEGLIGIBLE);
        assertThat(run(config(Severity.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP)).failed()).isFalse();
        assertThat(run(config(Severity.MEDIUM, true, Optional.empty(), Optional.empty()), sbom(APP)).failed()).isTrue();
        assertThat(run(config(Severity.CRITICAL, true, Optional.empty(), Optional.empty()), sbom(APP)).failed()).isFalse();
        scanner = new FakeScanner().with(B, "CVE-2", Severity.NEGLIGIBLE).with(B, "CVE-3", Severity.UNKNOWN);
        assertThat(run(config(Severity.LOW, true, Optional.empty(), Optional.empty()), sbom(APP)).failed())
                .as("negligible e unknown non superano mai la soglia").isFalse();
    }

    @Test
    @Tag("rf-03_03")
    @Tag("rf-02_01")
    @Tag("rf-10_01")
    @DisplayName("rf-02_01 rf-03_03 rf-10_01 componente colpito nel registro: la build fallisce con origine e percorso")
    void affectedInRegistry() {
        registry.asAccount(REGISTRANT);
        registry.register(RegistrationRequest.dependency(LOG, "", List.of()));
        registry.register(RegistrationRequest.dependency(B, "", List.of(LOG)));
        registry.asAccount(REPORTER).report(LOG, "CVE-2021-44228", Severity.CRITICAL);
        scanner.absent();
        var e = run(config(Severity.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP));
        assertThat(e.failed()).isTrue();
        assertThat(log()).contains(B + " origine=registro da " + LOG + " percorso: " + B + " → " + LOG);
        assertThat(e.notRegistered()).containsExactly(APP);
    }

    @Test
    @Tag("rf-08_10")
    @Tag("rf-03_03")
    @DisplayName("rf-08_10 rf-03_03 una segnalazione ritirata compare nel report ma non fa fallire")
    void withdrawnDoesNotCount() {
        registry.asAccount(REGISTRANT).register(RegistrationRequest.dependency(LOG, "", List.of()));
        registry.asAccount(REPORTER).report(LOG, "CVE-2021-44228", Severity.CRITICAL);
        registry.withdraw(LOG, "CVE-2021-44228");
        var e = run(config(Severity.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP));
        assertThat(e.failed()).isFalse();
        assertThat(log()).contains("ritirata").as("percorso di un solo nodo").doesNotContain("percorso:");
        assertThat(e.summary()).isEqualTo("nessuna vulnerabilità con gravità ≥ high");
    }

    @Test
    @Tag("rf-04_04")
    @Tag("rnf-06")
    @DisplayName("rf-04_04 rnf-06 registro irraggiungibile con fail attivo: la build si interrompe")
    void unreachableRegistryFails() {
        registry.unreachable();
        assertThatThrownBy(() -> run(config(Severity.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP)))
                .isInstanceOf(VerificationFlow.Interruption.class).hasMessageContaining("non risponde")
                .hasMessageContaining("begrape.failIfRegistryUnreachable=false");
    }

    @Test
    @Tag("rf-04_04")
    @DisplayName("rf-04_04 registro irraggiungibile con fail disattivo: avviso e sola scansione")
    void unreachableRegistryContinues() {
        registry.unreachable();
        scanner.with(B, "CVE-1", Severity.LOW);
        var e = run(config(Severity.HIGH, false, Optional.of(REGISTRANT_KEY), Optional.of(REPORTER_KEY)), sbom(APP));
        assertThat(e.failed()).isFalse();
        assertThat(warnings).as("i passi 8 e 9 non si tentano").singleElement().asString().contains("sola scansione");
        assertThat(log()).contains("Registro: non raggiungibile");
        assertThat(e.projectRegistered()).isFalse();
    }

    @Test
    @Tag("rf-04_04")
    @Tag("rnf-06")
    @DisplayName("rf-04_04 rnf-06 con fail attivo il registro che cade in un passo qualunque interrompe la build")
    void registryFallsWithFail() {
        scanner.with(LOG, "CVE-1", Severity.LOW).with(LOG, "CVE-2", Severity.LOW);
        for (var falling : everyStep()) {
            assertThatThrownBy(() -> run(config(Severity.HIGH, true, Optional.of(REGISTRANT_KEY), Optional.of(REPORTER_KEY)), falling, sbom(APP)))
                    .as(falling.step).isInstanceOf(VerificationFlow.Interruption.class).hasMessageContaining("non risponde")
                    .hasMessageContaining("Azione:").hasMessageContaining("begrape.failIfRegistryUnreachable=false");
            falling.assertFallenAndClosed();
        }
        assertThat(registry.component(APP)).isEmpty();
    }

    @Test
    @Tag("rf-04_04")
    @Tag("rnf-06")
    @DisplayName("rf-04_04 rnf-06 con fail disattivo il registro che cade dà un solo avviso e non viene più contattato")
    void registryFallsWithoutFail() {
        scanner.with(LOG, "CVE-1", Severity.LOW).with(LOG, "CVE-2", Severity.LOW);
        for (var falling : everyStep()) {
            warnings.clear();
            var e = run(config(Severity.HIGH, false, Optional.of(REGISTRANT_KEY), Optional.of(REPORTER_KEY)), falling, sbom(APP));
            assertThat(e.failed()).as(falling.step).isFalse();
            assertThat(e.projectRegistered()).as(falling.step).isFalse();
            assertThat(warnings).as(falling.step).singleElement().asString().contains("non risponde", "begrape.failIfRegistryUnreachable=false");
            falling.assertFallenAndClosed();
        }
        assertThat(registry.component(APP)).isEmpty();
    }

    @Test
    @Tag("rf-04_04")
    @Tag("rf-08_08")
    @DisplayName("rf-04_04 rf-08_08 se il registro cade a metà delle segnalazioni il log riporta quelle già inviate")
    void sentReportsAreLoggedAfterFall() {
        for (boolean fail : List.of(true, false)) {
            info.clear();
            // identificativi diversi a ogni giro: il registro conserva la segnalazione inviata nel precedente
            scanner = new FakeScanner().with(LOG, "CVE-1-" + fail, Severity.LOW).with(LOG, "CVE-2-" + fail, Severity.LOW);
            var c = config(Severity.HIGH, fail, Optional.of(REGISTRANT_KEY), Optional.of(REPORTER_KEY));
            var falling = new FallingRegistry("passo 9, a metà", "report", 2);
            if (fail) {
                assertThatThrownBy(() -> run(c, falling, sbom(APP))).isInstanceOf(VerificationFlow.Interruption.class);
            } else {
                run(c, falling, sbom(APP));
            }
            falling.assertFallenAndClosed();
            assertThat(info).as("fail=" + fail).contains("BeGrape: segnalate al registro 1 vulnerabilità");
        }
    }

    @Test
    @Tag("rf-04_04")
    @Tag("rf-03_02")
    @DisplayName("rf-04_04 rf-03_02 se il registro cade dopo la decisione la build sopra la soglia fallisce comunque")
    void failedDecisionSurvivesFall() {
        scanner.with(LOG, "CVE-2021-44228", Severity.CRITICAL);
        for (var falling : List.of(new FallingRegistry("passo 8", "registerBatch", 1), new FallingRegistry("passo 9", "report", 1))) {
            var e = run(config(Severity.HIGH, false, Optional.of(REGISTRANT_KEY), Optional.of(REPORTER_KEY)), falling, sbom(APP));
            falling.assertFallenAndClosed();
            assertThat(e.failed()).as(falling.step).isTrue();
            assertThat(e.summary()).as(falling.step).contains("CVE-2021-44228");
        }
    }

    @Test
    @Tag("rf-04_04")
    @DisplayName("rf-04_04 se il registro cade durante la lettura gli stati parziali si scartano e decide la scansione")
    void partialStatusesAreDiscarded() {
        registry.asAccount(REGISTRANT).register(RegistrationRequest.dependency(LOG, "", List.of()));
        registry.asAccount(REPORTER).report(LOG, "CVE-REGISTRO", Severity.CRITICAL);
        var c = config(Severity.HIGH, false, Optional.empty(), Optional.empty());
        var falling = new FallingRegistry("lettura", "component", 3);
        var e = run(c, falling, sbom(APP));
        falling.assertFallenAndClosed();
        assertThat(e.failed()).isFalse();
        assertThat(e.lines()).isEmpty();
        assertThat(e.notRegistered()).isEmpty();
        assertThat(info).contains("Registro: non raggiungibile");
        assertThat(warnings).singleElement().asString().contains("sola scansione");
        scanner.with(B, "CVE-SCANNER", Severity.CRITICAL);
        assertThat(run(c, new FallingRegistry("lettura", "component", 3), sbom(APP)).summary())
                .contains("CVE-SCANNER").doesNotContain("CVE-REGISTRO");
    }

    @Test
    @Tag("rf-02_03")
    @Tag("rf-04_04")
    @Tag("rf-02_06")
    @DisplayName("rf-02_03 rf-02_06 rf-04_04 senza registro e senza Grype il riepilogo dice che nessun controllo è stato eseguito")
    void nothingChecked() {
        registry.unreachable();
        scanner.absent();
        var e = run(config(Severity.HIGH, false, Optional.empty(), Optional.empty()), sbom(APP));
        assertThat(e.failed()).isFalse();
        assertThat(e.summary()).startsWith("nessun controllo eseguito").contains("Azione:").doesNotContain("nessuna vulnerabilità");
        assertThat(info).contains("  nessun controllo eseguito").doesNotContain("  nessuna");
        assertThat(log()).doesNotContain("si usano solo i dati del registro");
    }

    @Test
    @DisplayName("I client del registro si chiudono anche se la verifica termina con un errore imprevisto")
    void clientsAreClosedOnError() {
        var falling = new FallingRegistry("nessuna caduta", "", 0);
        var broken = new AdapterFactory() {
            @Override
            public RegistryClient registry(Optional<String> key) {
                return falling.registry(key);
            }

            @Override
            public SbomArchive archive() {
                return archive;
            }

            @Override
            public Scanner scanner() {
                throw new IllegalStateException("errore di prova");
            }
        };
        assertThatThrownBy(() -> run(config(Severity.HIGH, true, Optional.empty(), Optional.empty()), broken, sbom(APP)))
                .isInstanceOf(IllegalStateException.class);
        assertThat(falling.created).isEqualTo(1);
        assertThat(falling.closed).isEqualTo(1);
    }

    @Test
    @Tag("rf-02_03")
    @DisplayName("rf-02_03 senza Grype: solo registro, elenco dei componenti non analizzati")
    void withoutGrype() {
        scanner.absent();
        var e = run(config(Severity.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP));
        assertThat(e.notScanned()).containsExactlyInAnyOrder(APP, B, LOG);
        assertThat(log()).contains("Componenti non analizzati dallo scanner (3)").contains("Azione:").contains("begrape.grypePath");
        assertThat(info).contains("  nessuna").noneMatch(m -> m.startsWith("Grype non disponibile"));
        assertThat(warnings).anyMatch(w -> w.startsWith("Grype non disponibile"));
    }

    @Test
    @Tag("rf-04_05")
    @DisplayName("rf-04_05 senza credenziali: letture, scansione e report, nessuna transazione")
    void withoutCredentials() {
        scanner.with(LOG, "CVE-2021-44228", Severity.CRITICAL);
        run(config(Severity.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP));
        assertThat(registry.transactions()).isZero();
        assertThat(registry.componentCount()).isZero();
    }

    @Test
    @Tag("rf-06_12")
    @Tag("rf-06_08")
    @Tag("rf-08_08")
    @DisplayName("rf-06_08 rf-06_12 rf-08_08 build fallita: dipendenze registrate e segnalate, progetto no")
    void failedBuildRegistersDependencies() {
        scanner.with(LOG, "CVE-2021-44228", Severity.CRITICAL).with(LOG, "CVE-NEG", Severity.NEGLIGIBLE)
                .with(B, "CVE-LOW", Severity.LOW);
        var e = run(config(Severity.HIGH, true, Optional.of(REGISTRANT_KEY), Optional.of(REPORTER_KEY)), sbom(APP));
        assertThat(e.failed()).isTrue();
        assertThat(registry.component(B)).isPresent();
        assertThat(registry.component(LOG)).isPresent();
        assertThat(registry.component(APP)).isEmpty();
        assertThat(e.projectRegistered()).isFalse();
        assertThat(archive.fileCount()).as("nessuna SBOM archiviata").isZero();
        assertThat(registry.isActivelyReported(LOG, "CVE-2021-44228")).isTrue();
        assertThat(registry.reports(LOG)).as("negligible non si segnala").singleElement()
                .satisfies(r -> assertThat(r.severity()).isEqualTo(Severity.CRITICAL));
        assertThat(warnings).noneMatch(w -> w.startsWith("Segnalazione"));
        assertThat(registry.isActivelyReported(B, "CVE-LOW")).as("low si segnala anche sotto la soglia").isTrue();
        assertThat(info).contains("BeGrape: dipendenze registrate 2, già presenti 0",
                "BeGrape: segnalate al registro 2 vulnerabilità",
                "BeGrape: la build fallisce, il progetto non viene registrato (rf-06_12)");
    }

    @Test
    @Tag("rf-06_05")
    @Tag("rf-06_06")
    @DisplayName("rf-06_05 rf-06_06 build riuscita con registrante: progetto registrato con hash e riferimento")
    void successfulBuildRegistersProject() {
        var e = run(config(Severity.HIGH, true, Optional.of(REGISTRANT_KEY), Optional.empty()), sbom(APP));
        assertThat(e.failed()).isFalse();
        assertThat(e.projectRegistered()).isTrue();
        var app = registry.component(APP).orElseThrow();
        assertThat(app.sbomHash()).as("hash SHA-256 del file della SBOM").contains(Sha256.sha256(sbomFile));
        assertThat(archive.retrieve(app.sbomRef().orElseThrow())).as("il riferimento porta agli stessi byte").isEqualTo(sbomFile);
        assertThat(app.dependencies()).containsExactly(B);
        assertThat(archive.fileCount()).isEqualTo(1);
        assertThat(info).contains("BeGrape: progetto " + APP + " registrato con SBOM " + app.sbomRef().orElseThrow());
        // seconda build: il progetto è già presente, nessun errore
        var second = run(config(Severity.HIGH, true, Optional.of(REGISTRANT_KEY), Optional.empty()), sbom(APP));
        assertThat(second.projectRegistered()).isFalse();
        assertThat(log()).contains("già presente nel registro");
        assertThat(warnings).isEmpty();
    }

    @Test
    @Tag("rf-08_08")
    @DisplayName("rf-08_08 solo segnalatore: segnala solo componenti già registrati, una volta")
    void reporterOnly() {
        registry.asAccount(REGISTRANT).register(RegistrationRequest.dependency(LOG, "", List.of()));
        scanner.with(LOG, "CVE-2021-44228", Severity.CRITICAL).with(B, "CVE-B", Severity.HIGH);
        run(config(Severity.HIGH, true, Optional.empty(), Optional.of(REPORTER_KEY)), sbom(APP));
        assertThat(registry.isActivelyReported(LOG, "CVE-2021-44228")).isTrue();
        run(config(Severity.HIGH, true, Optional.empty(), Optional.of(REPORTER_KEY)), sbom(APP));
        assertThat(registry.reports(LOG)).hasSize(1);
        assertThat(registry.component(B)).isEmpty();
        assertThat(warnings).noneMatch(w -> w.contains("Segnalazione"));
    }

    @Test
    @Tag("rf-08_08")
    @Tag("rf-08_10")
    @DisplayName("rf-08_08 rf-08_10 verify con segnalatore non riattiva una vulnerabilità ritirata")
    void verifyDoesNotReactivateWithdrawn() {
        registry.asAccount(REGISTRANT).register(RegistrationRequest.dependency(LOG, "", List.of()));
        registry.asAccount(REGISTRANT).register(RegistrationRequest.dependency(B, "", List.of()));
        registry.asAccount(REPORTER).report(LOG, "CVE-2021-44228", Severity.CRITICAL);
        registry.withdraw(LOG, "CVE-2021-44228");
        int alertsBefore = registry.emittedAlerts().size();
        scanner.with(LOG, "CVE-2021-44228", Severity.CRITICAL).with(B, "CVE-NEW", Severity.HIGH);
        run(config(Severity.HIGH, true, Optional.empty(), Optional.of(REPORTER_KEY)), sbom(APP));
        assertThat(registry.isActivelyReported(LOG, "CVE-2021-44228")).isFalse();
        assertThat(registry.reports(LOG)).singleElement().satisfies(r -> assertThat(r.withdrawn()).isTrue());
        assertThat(registry.isActivelyReported(B, "CVE-NEW")).isTrue();
        assertThat(registry.emittedAlerts()).hasSize(alertsBefore + 1);
        assertThat(warnings).noneMatch(w -> w.contains("Segnalazione"));
        assertThat(info).contains("BeGrape: segnalate al registro 1 vulnerabilità");
    }

    @Test
    @Tag("rf-06_10")
    @DisplayName("rf-06_10 progetto SNAPSHOT: non registrato")
    void snapshot() {
        String snap = "pkg:maven/it.team34/app-a@1.0.0-SNAPSHOT?type=jar";
        var e = run(config(Severity.HIGH, true, Optional.of(REGISTRANT_KEY), Optional.empty()), sbom(snap));
        assertThat(e.failed()).isFalse();
        assertThat(e.projectRegistered()).isFalse();
        assertThat(registry.component(snap)).isEmpty();
        assertThat(registry.component(B)).isPresent();
        assertThat(archive.fileCount()).isZero();
        assertThat(info).contains("BeGrape: " + snap + " è una SNAPSHOT e non viene registrato");
    }

    @Test
    @Tag("rnf-06")
    @DisplayName("rnf-06 archivio irraggiungibile alla registrazione del progetto: interruzione o avviso secondo il parametro")
    void unreachableArchive() {
        archive.makeUnreachable();
        assertThatThrownBy(() -> run(config(Severity.HIGH, true, Optional.of(REGISTRANT_KEY), Optional.empty()), sbom(APP)))
                .isInstanceOf(VerificationFlow.Interruption.class)
                .hasMessageContaining("archivio fuori catena").hasMessageContaining("Azione:");
        var e = run(config(Severity.HIGH, false, Optional.of(REGISTRANT_KEY), Optional.empty()), sbom(APP));
        assertThat(e.failed()).isFalse();
        assertThat(e.projectRegistered()).isFalse();
        assertThat(registry.component(APP)).isEmpty();
        assertThat(warnings).anyMatch(w -> w.contains("Registrazione del progetto non riuscita"));
    }

    @Test
    @Tag("rf-05_03")
    @DisplayName("rf-05_03 errori di registrazione e segnalazione diventano avvisi e non interrompono il flusso")
    void errorsAsWarnings() {
        registry.asAccount(REGISTRANT).register(RegistrationRequest.dependency(LOG, "", List.of()));
        scanner.with(LOG, "CVE-1", Severity.HIGH);
        for (boolean fail : List.of(true, false)) {
            warnings.clear();
            var e = run(config(Severity.CRITICAL, fail, Optional.of(REGISTRANT_KEY), Optional.of(REPORTER_KEY)), withoutRoles(), sbom(APP));
            assertThat(e.failed()).isFalse();
            assertThat(e.projectRegistered()).isFalse();
            assertThat(warnings).as("fail=" + fail)
                    .anyMatch(w -> w.contains("Registrazione delle dipendenze non riuscita") && w.contains("Azione:"))
                    .anyMatch(w -> w.contains("Segnalazione di CVE-1"))
                    .anyMatch(w -> w.contains("Registrazione del progetto non riuscita"));
        }
    }

    @Test
    @Tag("rf-05_03")
    @Tag("rf-08_08")
    @DisplayName("rf-05_03 rf-08_08 una segnalazione che fallisce diventa un avviso e le successive si fanno comunque")
    void failedReportDoesNotStopTheOthers() {
        // un identificativo con uno spazio interno non è rappresentabile nel registro: la prima segnalazione fallisce
        scanner.with(LOG, "ID NON VALIDO", Severity.HIGH).with(LOG, "CVE-1", Severity.HIGH).with(B, "CVE-2", Severity.HIGH);
        run(config(Severity.CRITICAL, true, Optional.of(REGISTRANT_KEY), Optional.of(REPORTER_KEY)), sbom(APP));
        assertThat(warnings).singleElement().asString()
                .startsWith("Segnalazione di ID NON VALIDO su " + LOG + " non riuscita: ").contains("Azione:");
        assertThat(registry.isActivelyReported(LOG, "CVE-1")).isTrue();
        assertThat(registry.isActivelyReported(B, "CVE-2")).isTrue();
        assertThat(info).contains("BeGrape: segnalate al registro 2 vulnerabilità");
    }

    @Test
    @Tag("rnf-10")
    @DisplayName("rnf-10 le chiavi non compaiono mai nel log, nel riepilogo e nei messaggi d'errore")
    void keysNeverInTheLog() {
        var c = config(Severity.HIGH, true, Optional.of(REGISTRANT_KEY), Optional.of(REPORTER_KEY));
        var texts = new ArrayList<String>();
        texts.add(c.toString());
        // build riuscita, con il progetto registrato
        var successful = run(c, sbom(APP));
        assertThat(successful.projectRegistered()).isTrue();
        texts.add(successful.toString());
        // build fallita, con segnalazioni
        scanner.with(LOG, "CVE-2021-44228", Severity.CRITICAL);
        var failed = run(c, sbom(APP));
        assertThat(failed.failed()).isTrue();
        texts.add(failed.toString());
        // registrazioni e segnalazioni rifiutate; la critical si ritira, altrimenti il registro farebbe fallire anche queste build
        registry.asAccount(REPORTER).withdraw(LOG, "CVE-2021-44228");
        scanner = new FakeScanner().with(LOG, "CVE-1", Severity.LOW);
        texts.add(run(c, withoutRoles(), sbom(OTHER_APP)).toString());
        assertThat(warnings).anyMatch(w -> w.contains("Segnalazione di CVE-1"))
                .anyMatch(w -> w.contains("Registrazione del progetto non riuscita"));
        // archivio irraggiungibile: interruzione
        archive.makeUnreachable();
        assertThatThrownBy(() -> run(c, sbom(OTHER_APP))).isInstanceOf(VerificationFlow.Interruption.class)
                .satisfies(t -> texts.add(t + " " + t.getCause()));
        texts.add(log());
        assertThat(String.join("\n", texts)).doesNotContainIgnoringCase(REGISTRANT_KEY.substring(2))
                .doesNotContainIgnoringCase(REPORTER_KEY.substring(2));
    }

    /** Un registro che cade in ciascuno dei passi 4, 8, 9 e 10; l'ordine conta, perché i passi precedenti scrivono. */
    List<FallingRegistry> everyStep() {
        return List.of(new FallingRegistry("passo 4, prima lettura", "component", 1),
                new FallingRegistry("passo 4, a metà lettura", "component", 2),
                new FallingRegistry("passo 8", "registerBatch", 1),
                new FallingRegistry("passo 9", "report", 1),
                new FallingRegistry("passo 10", "registerBatch", 2));
    }

    /** Registro che smette di rispondere alla chiamata {@code occurrence} di {@code method} e conta quelle successive. */
    class FallingRegistry implements AdapterFactory {
        final String step;
        final String method;
        final int occurrence;
        int matching;
        int callsAfterFall;
        int created;
        int closed;
        boolean fallen;

        FallingRegistry(String step, String method, int occurrence) {
            this.step = step;
            this.method = method;
            this.occurrence = occurrence;
        }

        void assertFallenAndClosed() {
            assertThat(fallen).as(step + ": il registro è caduto").isTrue();
            assertThat(callsAfterFall).as(step + ": chiamate dopo la caduta").isZero();
            assertThat(closed).as(step + ": client chiusi").isEqualTo(created);
        }

        @Override
        public RegistryClient registry(Optional<String> key) {
            created++;
            RegistryClient view = factory.registry(key);
            return (RegistryClient) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class<?>[]{RegistryClient.class, AutoCloseable.class}, (proxy, called, args) -> {
                        if (called.getName().equals("close")) {
                            closed++;
                            return null;
                        }
                        if (fallen) {
                            callsAfterFall++;
                            throw new RegistryUnreachableException("http://nodo");
                        }
                        if (called.getName().equals(method) && ++matching == occurrence) {
                            fallen = true;
                            throw new RegistryUnreachableException("http://nodo");
                        }
                        try {
                            return called.invoke(view, args);
                        } catch (InvocationTargetException e) {
                            throw e.getCause();
                        }
                    });
        }

        @Override
        public SbomArchive archive() {
            return archive;
        }

        @Override
        public Scanner scanner() {
            return scanner;
        }
    }

    /** Chiavi valide ma account senza ruolo: il fake rifiuta registrazione e segnalazione. */
    AdapterFactory withoutRoles() {
        return new AdapterFactory() {
            @Override
            public RegistryClient registry(Optional<String> key) {
                return registry.view(key.isPresent() ? "0xnobody" : null);
            }

            @Override
            public SbomArchive archive() {
                return archive;
            }

            @Override
            public Scanner scanner() {
                return scanner;
            }
        };
    }
}
