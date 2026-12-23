package it.team34.begrape.scanner;

import it.team34.begrape.errors.IncompatibleScannerException;
import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.Severity;
import it.team34.begrape.types.Vulnerability;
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
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** GrypeScanner con un eseguibile finto (script shell) che imita le risposte di Grype. */
@DisabledOnOs(value = OS.WINDOWS, disabledReason = "Il Grype finto è uno script sh")
class GrypeScannerTest {

    private static final String LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar";
    private static final String VERSION = "echo '{\"version\":\"0.122.1\"}'";
    private static final String DATABASE = "echo '{\"built\":\"2026-12-10T06:26:23Z\",\"valid\":true}'";
    private static final String REPORT = """
            echo '{"matches":[{"vulnerability":{"id":"GHSA-jfh8-c2jp-5v3q","severity":"Critical"},"artifact":{"purl":"%s"}}]}'
            """.formatted(LOG4J).strip();

    @TempDir
    Path dir;

    /** Ogni argomento è il comando di shell eseguito per il rispettivo sottocomando di Grype. */
    private GrypeScanner fake(String version, String database, String scan, Duration timeout) throws IOException {
        Path f = dir.resolve("grype");
        Files.writeString(f, """
                #!/bin/sh
                echo "$@" >> "%s/calls"
                case "$1" in
                  version) %s ;;
                  db) %s ;;
                  sbom:*) test -f "${1#sbom:}" || { echo "unable to open file" >&2; exit 3; }; %s ;;
                esac
                """.formatted(dir, version, database, scan));
        Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rwx------"));
        return new GrypeScanner(f, timeout);
    }

    private GrypeScanner fake(String version, String database, String scan) throws IOException {
        return fake(version, database, scan, Duration.ofSeconds(10));
    }

    private static SbomDocument sbom() {
        return new SbomDocument(Optional.empty(), Map.of(LOG4J, "Apache-2.0"), Map.of());
    }

    @Test
    @Tag("rf-02_05")
    @Tag("rnf-11")
    @Tag("rnf-22")
    @DisplayName("rf-02_05 rnf-11 rnf-22 Grype come processo: vulnerabilità, versione e data della base dati")
    void scan() throws IOException {
        var s = fake(VERSION, DATABASE, REPORT);
        assertThat(s.isAvailable()).isTrue();
        assertThat(s.version()).isEqualTo("0.122.1");
        assertThat(s.databaseDate()).contains("2026-12-10T06:26:23Z");
        assertThat(s.scan(sbom())).containsExactly(new Vulnerability("GHSA-jfh8-c2jp-5v3q", LOG4J, Severity.CRITICAL));
        assertThat(Files.readString(dir.resolve("calls")))
                .containsOnlyOnce("version -o json")
                .containsPattern("sbom:\\S+ -o json --by-cve");
    }

    @Test
    @Tag("rnf-32")
    @DisplayName("rnf-32 una versione precedente a 0.115.0 viene rifiutata a ogni chiamata")
    void oldVersion() throws IOException {
        var s = fake("echo '{\"version\":\"0.114.9\"}'", DATABASE, REPORT);
        for (int i = 0; i < 2; i++) {
            assertThatThrownBy(s::isAvailable).isInstanceOf(IncompatibleScannerException.class)
                    .hasMessageContaining("0.114.9").hasMessageContaining("0.115.0").hasMessageContaining("Azione:");
            assertThatThrownBy(() -> s.scan(sbom())).isInstanceOf(IncompatibleScannerException.class);
        }
        assertThat(Files.readString(dir.resolve("calls"))).doesNotContain("sbom:");
    }

    @Test
    @Tag("rf-02_03")
    @DisplayName("rf-02_03 comando assente: lo scanner non è disponibile")
    void missing() {
        var s = new GrypeScanner(dir.resolve("non-esiste"), Duration.ofSeconds(5));
        assertThat(s.isAvailable()).isFalse();
        assertThat(s.databaseDate()).isEmpty();
        assertThatThrownBy(() -> s.scan(sbom())).isInstanceOf(IncompatibleScannerException.class)
                .hasMessageContaining("non è disponibile");
    }

    @Test
    @Tag("rnf-11")
    @Tag("rnf-16")
    @DisplayName("rnf-11 rnf-16 base dati scaduta: la data resta nota e l'analisi fallisce con il motivo")
    void staleDatabase() throws IOException {
        var s = fake(VERSION,
                "echo '{\"built\":\"2026-12-01T06:26:23Z\",\"valid\":false}'; exit 1",
                "echo 'failed to load vulnerability db' >&2; exit 1");
        assertThat(s.databaseDate()).contains("2026-12-01T06:26:23Z");
        assertThatThrownBy(() -> s.scan(sbom())).isInstanceOf(IncompatibleScannerException.class)
                .hasMessageContaining("failed to load vulnerability db").hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rnf-11")
    @DisplayName("rnf-11 base dati assente o stato illeggibile: la data non è nota")
    void unknownDatabaseDate() throws IOException {
        for (String status : List.of(
                "echo '{\"schemaVersion\":\"\",\"valid\":false,\"error\":\"database does not exist\"}'; exit 1",
                "echo 'errore' >&2; exit 1",
                "echo '{\"built\":\"2026-12-10T06:26:23Z\"}'; exit 2")) {
            assertThat(fake(VERSION, status, REPORT).databaseDate()).as(status).isEmpty();
        }
    }

    @Test
    @Tag("rnf-05")
    @DisplayName("rnf-05 la soglia fail-on-severity dell'utente viene annullata: il report non va perso")
    void userThresholdIsDisabled() throws IOException {
        // Come Grype: la variabile, anche vuota, prevale sul valore "high" del file di configurazione
        var s = fake(VERSION, DATABASE, REPORT + "; test -z \"${GRYPE_FAIL_ON_SEVERITY-high}\" || exit 2");
        assertThat(s.scan(sbom())).hasSize(1);
    }

    @Test
    @Tag("rnf-16")
    @DisplayName("rnf-16 il messaggio d'errore di Grype viene chiesto senza codici colore")
    void errorWithoutColors() throws IOException {
        var s = fake(VERSION, DATABASE, "echo \"NO_COLOR=$NO_COLOR\" >&2; exit 1");
        assertThatThrownBy(() -> s.scan(sbom())).isInstanceOf(IncompatibleScannerException.class)
                .hasMessageContaining("codice errore 1: NO_COLOR=1");
    }

    @Test
    @Tag("rnf-16")
    @DisplayName("rnf-16 SBOM inesistente: l'analisi fallisce con il motivo")
    void missingSbom() throws IOException {
        var s = fake(VERSION, DATABASE, REPORT);
        assertThatThrownBy(() -> s.scan(dir.resolve("manca.json"))).isInstanceOf(IncompatibleScannerException.class)
                .hasMessageContaining("codice errore 3: unable to open file");
    }

    @Test
    @Tag("rnf-22")
    @DisplayName("rnf-22 uno stderr molto lungo non blocca il processo")
    void longStderr() throws IOException {
        var s = fake(VERSION, DATABASE, "head -c 1000000 /dev/zero >&2; " + REPORT);
        assertThat(s.scan(sbom())).hasSize(1);
    }

    @Test
    @DisplayName("Un report non JSON fa fallire l'analisi")
    void invalidReport() throws IOException {
        var s = fake(VERSION, DATABASE, "echo 'non json'");
        assertThatThrownBy(() -> s.scan(sbom())).isInstanceOf(IncompatibleScannerException.class);
    }

    @Test
    @DisplayName("L'analisi che supera il tempo massimo viene interrotta")
    void timeout() throws IOException {
        var s = fake(VERSION, DATABASE, "exec sleep 5", Duration.ofMillis(300));
        assertThatThrownBy(() -> s.scan(sbom())).isInstanceOf(IncompatibleScannerException.class)
                .hasMessageContaining("entro");
    }
}
