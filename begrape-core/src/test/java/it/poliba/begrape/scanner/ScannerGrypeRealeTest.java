package it.poliba.begrape.scanner;

import it.poliba.begrape.dominio.DocumentoSbom;
import it.poliba.begrape.dominio.Gravita;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

/** Grype reale, se installato con la base dati: saltato altrimenti. */
class ScannerGrypeRealeTest {

    @Test
    @Tag("rf-02_02")
    @Tag("rnf-32")
    @DisplayName("rf-02_02 rnf-32 Grype reale trova Log4Shell in log4j-core 2.14.1")
    void log4shell() {
        var s = new ScannerGrype(Path.of(System.getenv().getOrDefault("BEGRAPE_PERCORSO_GRYPE", "grype")), Duration.ofSeconds(180));
        Assumptions.assumeTrue(s.disponibile(), "Grype non installato");
        Assumptions.assumeTrue(s.dataBaseDati().isPresent(), "base dati di Grype assente");
        String purl = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar";
        var v = s.analizza(new DocumentoSbom(Optional.empty(), Map.of(purl, "Apache-2.0"), Map.of()));
        assertThat(v).anySatisfy(x -> {
            assertThat(x.id()).isEqualTo("CVE-2021-44228");
            assertThat(x.gravita()).isEqualTo(Gravita.CRITICAL);
            assertThat(x.purl()).isEqualTo(purl);
        });
    }
}
