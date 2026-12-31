package it.team34.begrape.scanner;

import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.Severity;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

/** Grype reale, se installato con una base dati valida: saltato altrimenti. */
class RealGrypeScannerTest {

    private static final String GRYPE = System.getenv().getOrDefault("BEGRAPE_GRYPE_PATH", "grype");

    /** databaseDate() non basta: restituisce la data anche se la base dati è scaduta e l'analisi fallirebbe. */
    private static boolean hasValidDatabase() throws IOException, InterruptedException {
        return new ProcessBuilder(GRYPE, "db", "status")
                .redirectErrorStream(true)
                .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                .start().waitFor() == 0;
    }

    @Test
    @Tag("rf-02_02")
    @Tag("rnf-32")
    @DisplayName("rf-02_02 rnf-32 Grype reale trova Log4Shell in log4j-core 2.14.1")
    void log4shell() throws IOException, InterruptedException {
        var s = new GrypeScanner(Path.of(GRYPE), Duration.ofSeconds(180));
        Assumptions.assumeTrue(s.isAvailable(), "Grype non installato");
        Assumptions.assumeTrue(hasValidDatabase(), "base dati di Grype assente o scaduta");
        String purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar";
        var found = s.scan(new SbomDocument(Optional.empty(), Map.of(purl, "Apache-2.0"), Map.of()));
        assertThat(found).anySatisfy(v -> {
            assertThat(v.id()).isEqualTo("CVE-2021-44228");
            assertThat(v.severity()).isEqualTo(Severity.CRITICAL);
            assertThat(v.purl()).isEqualTo(purl);
        });
    }
}
