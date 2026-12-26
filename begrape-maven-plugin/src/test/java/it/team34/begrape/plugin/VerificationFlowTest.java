package it.team34.begrape.plugin;

import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.SbomArchive;
import it.team34.begrape.interfaces.Scanner;
import it.team34.begrape.sbom.SbomWriter;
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
        return new VerificationFlow(c, factory, new Output() {
            @Override
            public void info(String message) {
                info.add(message);
            }

            @Override
            public void warning(String message) {
                warnings.add(message);
            }
        }).run(s, SbomWriter.write(s));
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
        assertThat(warnings).anyMatch(w -> w.contains("sola scansione"));
        assertThat(log()).contains("Registro: non raggiungibile");
        assertThat(e.projectRegistered()).isFalse();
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
}
