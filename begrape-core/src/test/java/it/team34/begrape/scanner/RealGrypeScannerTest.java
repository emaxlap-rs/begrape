package it.team34.begrape.scanner;

import it.team34.begrape.errors.IncompatibleScannerException;
import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.Severity;
import it.team34.begrape.types.Vulnerability;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.DisabledOnOs;
import org.junit.jupiter.api.condition.OS;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Grype reale, se installato con la base dati: saltato altrimenti. */
class RealGrypeScannerTest {

    private static final String GRYPE = System.getenv().getOrDefault("BEGRAPE_GRYPE_PATH", "grype");
    private static final String LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar";

    @TempDir
    Path dir;

    @BeforeAll
    static void requireGrype() {
        var s = new GrypeScanner(Path.of(GRYPE), Duration.ofSeconds(180));
        Assumptions.assumeTrue(s.isAvailable(), "Grype non installato");
        Assumptions.assumeTrue(s.databaseDate().isPresent(), "base dati di Grype assente");
    }

    /** Grype reale con le variabili d'ambiente indicate, senza rete: l'esito non dipende dall'età della base dati. */
    private GrypeScanner withEnvironment(String variables) throws IOException {
        Path f = dir.resolve("grype");
        Files.writeString(f, """
                #!/bin/sh
                export GRYPE_DB_AUTO_UPDATE=false %s
                exec "%s" "$@"
                """.formatted(variables, GRYPE));
        Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rwx------"));
        return new GrypeScanner(f, Duration.ofSeconds(180));
    }

    private static SbomDocument sbom(String... purls) {
        Map<String, String> licenses = new LinkedHashMap<>();
        for (String purl : purls) {
            licenses.put(purl, "Apache-2.0");
        }
        return new SbomDocument(Optional.empty(), licenses, Map.of());
    }

    @Test
    @Tag("rf-02_02")
    @Tag("rnf-32")
    @DisplayName("rf-02_02 rnf-32 Grype reale trova Log4Shell in log4j-core 2.14.1")
    void log4shell() {
        var s = new GrypeScanner(Path.of(GRYPE), Duration.ofSeconds(180));
        assertThat(s.scan(sbom(LOG4J))).contains(new Vulnerability("CVE-2021-44228", LOG4J, Severity.CRITICAL));
    }

    @Test
    @Tag("rnf-05")
    @DisabledOnOs(value = OS.WINDOWS, disabledReason = "Usa uno script sh")
    @DisplayName("rnf-05 Grype reale: fail-on-severity nella configurazione dell'utente non fa perdere il report")
    void userThreshold() throws IOException {
        Path config = Files.writeString(dir.resolve("grype.yaml"), "fail-on-severity: high\n");
        var s = withEnvironment("GRYPE_DB_VALIDATE_AGE=false GRYPE_CONFIG='" + config + "'");
        assertThat(s.scan(sbom(LOG4J))).extracting(Vulnerability::id).contains("CVE-2021-44228");
    }

    @Test
    @Tag("rnf-11")
    @Tag("rnf-16")
    @DisabledOnOs(value = OS.WINDOWS, disabledReason = "Usa uno script sh")
    @DisplayName("rnf-11 rnf-16 Grype reale, base dati scaduta: data nota e analisi fallita con il motivo, senza colori")
    void staleDatabase() throws IOException {
        var s = withEnvironment("GRYPE_DB_VALIDATE_AGE=true GRYPE_DB_MAX_ALLOWED_BUILT_AGE=1s");
        assertThat(s.databaseDate()).isPresent();
        assertThatThrownBy(() -> s.scan(sbom(LOG4J))).isInstanceOf(IncompatibleScannerException.class)
                .hasMessageContaining("max allowed age").hasMessageNotContaining("\u001B");
    }

    @Test
    @Tag("rf-02_05")
    @Tag("rnf-13")
    @DisabledOnOs(value = OS.WINDOWS, disabledReason = "Usa uno script sh")
    @DisplayName("rf-02_05 rnf-13 Grype reale: i purl con classifier e caratteri codificati tornano invariati")
    void purlsAreUnchanged() throws IOException {
        String classifier = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?classifier=tests&type=jar";
        String encoded = "pkg:maven/org.apache.logging.log4j/log4j-core@2.13.0%2Bb1?type=jar";
        var s = withEnvironment("GRYPE_DB_VALIDATE_AGE=false");
        assertThat(s.scan(sbom(classifier, encoded))).extracting(Vulnerability::purl)
                .containsOnly(classifier, encoded);
    }

    @Test
    @Tag("rf-02_05")
    @DisabledOnOs(value = OS.WINDOWS, disabledReason = "Usa uno script sh")
    @DisplayName("rf-02_05 Grype reale: una SBOM senza componenti non ha vulnerabilità")
    void emptySbom() throws IOException {
        assertThat(withEnvironment("GRYPE_DB_VALIDATE_AGE=false").scan(sbom())).isEmpty();
    }
}
