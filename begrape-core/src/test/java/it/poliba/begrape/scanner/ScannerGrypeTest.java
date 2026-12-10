package it.poliba.begrape.scanner;

import it.poliba.begrape.dominio.DocumentoSbom;
import it.poliba.begrape.dominio.Gravita;
import it.poliba.begrape.dominio.Vulnerabilita;
import it.poliba.begrape.errori.ScannerNonCompatibileException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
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

/** ScannerGrype con un eseguibile finto (script shell) che imita le risposte di Grype. */
class ScannerGrypeTest {

    @TempDir
    Path dir;

    static final String REPORT = """
            {"matches":[
              {"vulnerability":{"id":"cve-2021-44228","severity":"Critical"},
               "artifact":{"purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"}},
              {"vulnerability":{"id":"CVE-2021-44228","severity":"Critical"},
               "artifact":{"purl":"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"}},
              {"vulnerability":{"id":"GHSA-xxxx","severity":"Negligible"},"artifact":{"purl":"pkg:maven/x/y@1"}},
              {"vulnerability":{"id":"","severity":"High"},"artifact":{"purl":"pkg:maven/x/y@1"}},
              {"vulnerability":{"id":"CVE-9","severity":"Strana"},"artifact":{"purl":"non-purl"}}
            ]}""";

    private Path finto(String versione, String corpoSbom, int codice) throws IOException {
        Path f = dir.resolve("grype");
        Files.writeString(dir.resolve("version.json"), "{\"version\":\"" + versione + "\"}");
        Files.writeString(dir.resolve("db.json"), "{\"built\":\"2026-12-10T06:26:23Z\",\"valid\":true}");
        Files.writeString(dir.resolve("report.json"), corpoSbom);
        Files.writeString(f, """
                #!/bin/sh
                case "$1" in
                  version) cat "%1$s/version.json" ;;
                  db) cat "%1$s/db.json" ;;
                  sbom:*) test -f "${1#sbom:}" || exit 3; echo "errore finto" >&2; cat "%1$s/report.json"; exit %2$d ;;
                esac
                """.formatted(dir, codice));
        Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rwx------"));
        return f;
    }

    private static DocumentoSbom sbom() {
        return new DocumentoSbom(Optional.empty(),
                Map.of("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar", "Apache-2.0"), Map.of());
    }

    @Test
    @Tag("rf-02_05")
    @Tag("rnf-22")
    @Tag("rnf-11")
    @DisplayName("rf-02_05 rnf-11 rnf-22 Grype come processo: id normalizzati, gravità, purl, versione e data della base dati")
    void analisi() throws IOException {
        var s = new ScannerGrype(finto("0.122.1", REPORT, 0), Duration.ofSeconds(10));
        assertThat(s.disponibile()).isTrue();
        assertThat(s.versione()).isEqualTo("0.122.1");
        assertThat(s.dataBaseDati()).contains("2026-12-10T06:26:23Z");
        List<Vulnerabilita> v = s.analizza(sbom());
        assertThat(v).containsExactly(
                new Vulnerabilita("CVE-2021-44228", "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar", Gravita.CRITICAL),
                new Vulnerabilita("GHSA-XXXX", "pkg:maven/x/y@1", Gravita.NEGLIGIBLE),
                new Vulnerabilita("CVE-9", "non-purl", Gravita.UNKNOWN));
    }

    @Test
    @Tag("rnf-32")
    @DisplayName("rnf-32 una versione di Grype precedente a 0.115.0 viene rifiutata")
    void versioneVecchia() throws IOException {
        var s = new ScannerGrype(finto("0.100.0", REPORT, 0), Duration.ofSeconds(10));
        assertThatThrownBy(s::disponibile).isInstanceOf(ScannerNonCompatibileException.class)
                .hasMessageContaining("0.115.0").hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rf-02_03")
    @DisplayName("rf-02_03 comando assente: lo scanner non è disponibile")
    void assente() {
        var s = new ScannerGrype(dir.resolve("non-esiste"), Duration.ofSeconds(5));
        assertThat(s.disponibile()).isFalse();
        assertThat(s.dataBaseDati()).isEmpty();
    }

    @Test
    @DisplayName("Uscita con errore: eccezione con lo stderr di Grype")
    void errore() throws IOException {
        var s = new ScannerGrype(finto("0.122.1", REPORT, 2), Duration.ofSeconds(10));
        assertThatThrownBy(() -> s.analizza(sbom())).isInstanceOf(ScannerNonCompatibileException.class)
                .hasMessageContaining("errore finto");
    }

    @Test
    @DisplayName("Report non JSON: eccezione con causa e azione")
    void nonJson() throws IOException {
        var s = new ScannerGrype(finto("0.122.1", "non json", 0), Duration.ofSeconds(10));
        assertThatThrownBy(() -> s.analizza(sbom())).isInstanceOf(ScannerNonCompatibileException.class);
    }

    @Test
    @DisplayName("Timeout dell'analisi")
    void timeout() throws IOException {
        Path f = dir.resolve("lento");
        Files.writeString(f, "#!/bin/sh\nsleep 5\n");
        Files.setPosixFilePermissions(f, PosixFilePermissions.fromString("rwx------"));
        assertThatThrownBy(() -> new ScannerGrype(f, Duration.ofMillis(300)).analizza(dir.resolve("x.json")))
                .isInstanceOf(ScannerNonCompatibileException.class).hasMessageContaining("entro");
    }

    @Test
    @DisplayName("Confronto di versioni e campi alternativi della data")
    void lettore() {
        assertThat(LettoreReportGrype.almeno("v0.115.0", "0.115.0")).isTrue();
        assertThat(LettoreReportGrype.almeno("1.0.0-rc1", "0.115.0")).isTrue();
        assertThat(LettoreReportGrype.almeno("0.114.9", "0.115.0")).isFalse();
        assertThat(LettoreReportGrype.almeno("x.y", "0.115.0")).isFalse();
        assertThat(LettoreReportGrype.dataBaseDati("{\"buildDate\":\"d\"}")).contains("d");
        assertThat(LettoreReportGrype.dataBaseDati("{}")).isEmpty();
    }
}
