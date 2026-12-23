package it.team34.begrape.scanner;

import it.team34.begrape.errors.IncompatibleScannerException;
import it.team34.begrape.types.Severity;
import it.team34.begrape.types.Vulnerability;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class GrypeOutputReaderTest {

    private static final String LOG4J = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1";

    /** Uscita reale di {@code grype version -o json} (0.122.1), ridotta. */
    private static final String VERSION_JSON = """
            {"application": "grype", "buildDate": "2026-11-18T14:07:06Z", "gitDescription": "v0.122.1",
             "supportedDbSchema": 6, "version": "0.122.1"}
            """;

    /** Un elemento di {@code matches[]} con i soli campi letti dal parser. */
    private static String match(String id, String severity, String purl) {
        return """
                {"vulnerability": {"id": "%s", "severity": "%s"}, "artifact": {"purl": "%s"}}
                """.formatted(id, severity, purl);
    }

    private static String report(String... matches) {
        return "{\"matches\": [" + String.join(",", matches) + "], \"descriptor\": {\"name\": \"grype\"}}";
    }

    @Test
    @Tag("rf-02_05")
    @DisplayName("rf-02_05 vulnerabilità: id come lo dà Grype (senza spazi), purl e gravità dal report")
    void readsMatch() {
        String json = report(
                match("GHSA-jfh8-c2jp-5v3q", "Critical", LOG4J),
                match(" CVE-2021-45046 ", "Critical", LOG4J));
        assertThat(GrypeOutputReader.vulnerabilities(json)).containsExactly(
                new Vulnerability("GHSA-jfh8-c2jp-5v3q", LOG4J, Severity.CRITICAL),
                new Vulnerability("CVE-2021-45046", LOG4J, Severity.CRITICAL));
    }

    @Test
    @Tag("rf-02_05")
    @DisplayName("rf-02_05 vulnerabilità: un report senza risultati dà una lista vuota")
    void emptyMatches() {
        assertThat(GrypeOutputReader.vulnerabilities(report())).isEmpty();
    }

    @Test
    @Tag("rnf-05")
    @DisplayName("rnf-05 vulnerabilità: senza l'array matches lo scanner è incompatibile")
    void missingMatches() {
        for (String json : List.of("{}", "{\"matches\": null}", "{\"matches\": {}}", "[]", "")) {
            assertThatThrownBy(() -> GrypeOutputReader.vulnerabilities(json))
                    .as("input: '%s'", json)
                    .isInstanceOf(IncompatibleScannerException.class);
        }
    }

    @Test
    @Tag("rf-02_05")
    @DisplayName("rf-02_05 vulnerabilità: i risultati senza id o senza purl vengono scartati")
    void skipsIncompleteMatches() {
        String json = """
                {"matches": [
                  {"vulnerability": {"severity": "High"}, "artifact": {"purl": "%1$s"}},
                  {"vulnerability": {"id": "CVE-2021-44228", "severity": "High"}, "artifact": {}},
                  {"vulnerability": {"id": "  ", "severity": "High"}, "artifact": {"purl": "%1$s"}},
                  {"vulnerability": {"id": "CVE-2021-44228", "severity": "High"}, "artifact": {"purl": ""}},
                  {"vulnerability": {"id": "CVE-2021-45046", "severity": "Critical"}, "artifact": {"purl": "%1$s"}}
                ]}
                """.formatted(LOG4J);
        assertThat(GrypeOutputReader.vulnerabilities(json))
                .containsExactly(new Vulnerability("CVE-2021-45046", LOG4J, Severity.CRITICAL));
    }

    @Test
    @Tag("rf-02_05")
    @DisplayName("rf-02_05 vulnerabilità: duplicati eliminati, ordine del report mantenuto")
    void deduplicatesKeepingOrder() {
        String json = report(
                match("CVE-2021-45046", "Critical", LOG4J),
                match("CVE-2021-44228", "Critical", LOG4J),
                match("CVE-2021-45046", "Critical", LOG4J)); // con --by-cve, stesso difetto da GitHub e da NVD
        assertThat(GrypeOutputReader.vulnerabilities(json)).containsExactly(
                new Vulnerability("CVE-2021-45046", LOG4J, Severity.CRITICAL),
                new Vulnerability("CVE-2021-44228", LOG4J, Severity.CRITICAL));
    }

    @Test
    @Tag("rf-02_05")
    @DisplayName("rf-02_05 vulnerabilità: gravità convertita, valori ignoti o assenti diventano UNKNOWN")
    void severities() {
        String purl = "pkg:maven/x/a@1";
        String json = report(
                match("CVE-1", "Negligible", purl),
                match("CVE-2", "low", purl),
                match("CVE-3", "Unknown", purl),
                match("CVE-4", "boh", purl),
                "{\"vulnerability\": {\"id\": \"CVE-5\"}, \"artifact\": {\"purl\": \"" + purl + "\"}}");
        assertThat(GrypeOutputReader.vulnerabilities(json))
                .extracting(Vulnerability::severity)
                .containsExactly(Severity.NEGLIGIBLE, Severity.LOW, Severity.UNKNOWN, Severity.UNKNOWN, Severity.UNKNOWN);
    }

    @Test
    @Tag("rnf-13")
    @DisplayName("rnf-13 vulnerabilità: purl canonicalizzato se valido, altrimenti lasciato com'è")
    void purls() {
        String json = report(
                match("CVE-1", "High", "pkg:MAVEN/x/a@1?type=jar&classifier=sources"),
                match("CVE-2", "High", "pkg:maven/x/a"));
        assertThat(GrypeOutputReader.vulnerabilities(json))
                .extracting(Vulnerability::purl)
                .containsExactly("pkg:maven/x/a@1?classifier=sources&type=jar", "pkg:maven/x/a");
    }

    @Test
    @Tag("rnf-11")
    @DisplayName("rnf-11 versione dello scanner dal campo version di grype version -o json")
    void version() {
        assertThat(GrypeOutputReader.version(VERSION_JSON)).isEqualTo("0.122.1");
        assertThat(GrypeOutputReader.versionIsAtLeast(GrypeOutputReader.version(VERSION_JSON), "0.115.0")).isTrue();
        assertThat(GrypeOutputReader.version("{}")).isEmpty();
        assertThat(GrypeOutputReader.version("{\"version\": null}")).isEmpty();
        // il report di una scansione non ha version in cima: la versione sta in descriptor
        assertThat(GrypeOutputReader.version(report())).isEmpty();
    }

    @Test
    @Tag("rnf-11")
    @DisplayName("rnf-11 data della base dati dal campo built di grype db status -o json")
    void databaseDate() {
        String status = """
                {"schemaVersion": "v6.1.10", "built": "2026-12-11T06:24:32Z", "valid": false,
                 "error": "the vulnerability database was built 1 week ago (max allowed age is 5 days)"}
                """;
        assertThat(GrypeOutputReader.databaseDate(status)).contains("2026-12-11T06:24:32Z");
        assertThat(GrypeOutputReader.databaseDate("{\"built\": null}")).isEmpty();
        assertThat(GrypeOutputReader.databaseDate("{}")).isEmpty();
        // buildDate di grype version è la data dell'eseguibile, non della base dati
        assertThat(GrypeOutputReader.databaseDate(VERSION_JSON)).isEmpty();
    }

    @Test
    @DisplayName("Un'uscita che non è JSON rende lo scanner incompatibile")
    void invalidJson() {
        for (String broken : List.of("{\"matches\": [", "[0006] ERROR the vulnerability database was built 1 week ago")) {
            assertThatThrownBy(() -> GrypeOutputReader.vulnerabilities(broken)).isInstanceOf(IncompatibleScannerException.class);
            assertThatThrownBy(() -> GrypeOutputReader.version(broken)).isInstanceOf(IncompatibleScannerException.class);
            assertThatThrownBy(() -> GrypeOutputReader.databaseDate(broken)).isInstanceOf(IncompatibleScannerException.class);
        }
    }

    private static void assertEquivalent(String a, String b) {
        assertThat(GrypeOutputReader.versionIsAtLeast(a, b)).as("%s >= %s", a, b).isTrue();
        assertThat(GrypeOutputReader.versionIsAtLeast(b, a)).as("%s >= %s", b, a).isTrue();
    }

    private static void assertNewer(String newer, String older) {
        assertThat(GrypeOutputReader.versionIsAtLeast(newer, older)).as("%s >= %s", newer, older).isTrue();
        assertThat(GrypeOutputReader.versionIsAtLeast(older, newer)).as("%s >= %s", older, newer).isFalse();
    }

    @Test
    @Tag("rf-02_05")
    @DisplayName("rf-02_05 versioni: prefisso v/V e spazi vengono ignorati")
    void prefixAndWhitespace() {
        assertEquivalent("1.2.3", "1.2.3");
        assertEquivalent("v1.2.3", "1.2.3");
        assertEquivalent("V1.2.3", "1.2.3");
        assertEquivalent("  v1.2.3  ", "1.2.3");
        assertEquivalent("V1.2.3\n", "1.2.3");
        assertEquivalent("\tv0.74.1", "0.74.1");
    }

    @Test
    @Tag("rf-02_05")
    @DisplayName("rf-02_05 versioni: prerelease e build non contano")
    void prereleaseAndBuild() {
        assertEquivalent("0.74.0-beta.1", "0.74.0");
        assertEquivalent("0.74.0+abc123", "0.74.0");
        assertEquivalent("v0.74.0-rc.2+20240101", "0.74.0");
    }

    @Test
    @Tag("rf-02_05")
    @DisplayName("rf-02_05 versioni: parti mancanti, in più o non numeriche valgono 0 o sono ignorate")
    void irregularParts() {
        assertEquivalent("1.5", "1.5.0");
        assertEquivalent("1", "1.0.0");
        assertEquivalent("1.2.3.4", "1.2.3");
        assertEquivalent("1.x.3", "1.0.3");
        assertEquivalent("01.02.03", "1.2.3");
        assertEquivalent("", "0.0.0");
        assertEquivalent("v", "0.0.0");
    }

    @Test
    @Tag("rf-02_05")
    @DisplayName("rf-02_05 versioni: confronto numerico, non alfabetico")
    void numericOrdering() {
        assertNewer("0.10.0", "0.9.0");
        assertNewer("1.0.0", "0.99.99");
        assertNewer("0.74.1", "0.74.0");
        assertNewer("V2.0.0", "v1.9.9");
    }
}