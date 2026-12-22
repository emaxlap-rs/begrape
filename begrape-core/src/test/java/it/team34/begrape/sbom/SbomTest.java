package it.team34.begrape.sbom;

import it.team34.begrape.domain.SbomDocument;
import it.team34.begrape.domain.Severity;
import it.team34.begrape.domain.Purl;
import it.team34.begrape.error.InvalidPurlException;
import it.team34.begrape.error.InvalidSbomException;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SbomTest {

    static final String APP =
            "pkg:maven/it.team34/app@1.0.0?type=jar";

    static final String LOG =
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar";

    static final String API =
            "pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1?type=jar";

    static SbomDocument example() {
        Map<String, String> licenses = new LinkedHashMap<>();

        licenses.put(APP, "NOASSERTION");
        licenses.put(LOG, "Apache-2.0");
        licenses.put(API, "Apache-2.0");

        return new SbomDocument(
                Optional.of(APP),
                licenses,
                Map.of(APP, List.of(LOG), LOG, List.of(API)));
    }

    @Test
    @Tag("rf-01_01")
    @Tag("rf-01_04")
    @Tag("rnf-26")
    @DisplayName("La lettura e riscrittura CycloneDX 1.7 preserva componenti e dipendenze")
    void roundTrip() {
        byte[] json = SbomWriter.write(example());

        String text = new String(json, StandardCharsets.UTF_8);

        assertThat(text)
                .contains("\"specVersion\" : \"1.7\"")
                .contains("\"bomFormat\" : \"CycloneDX\"");

        SbomDocument document = new SbomReader(s -> { }).read(json);

        assertThat(document.project()).contains(APP);
        assertThat(document.purl()).containsExactly(APP, LOG, API);
        assertThat(document.dependenciesOf(APP)).containsExactly(LOG);
        assertThat(document.dependenciesOf(LOG)).containsExactly(API);
        assertThat(document.licenseOf(LOG)).isEqualTo("Apache-2.0");
        assertThat(document.licenseOf(APP)).isEqualTo("NOASSERTION");
    }

    @Test
    @Tag("rnf-29")
    @DisplayName("La SBOM generata non contiene metadati personali")
    void noPersonalData() {
        String text = new String(
                SbomWriter.write(example()),
                StandardCharsets.UTF_8);

        assertThat(text)
                .doesNotContain("authors")
                .doesNotContain("contact")
                .doesNotContain("manufacturer")
                .doesNotContainPattern("[\\w.]+@[\\w-]+\\.[a-z]{2,}");
    }

    @Test
    @Tag("rnf-13")
    @DisplayName("I componenti senza PURL valido vengono esclusi con un avviso")
    void componentsWithoutPurl() {
        String json = """
                {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
                 "components":[
                   {"type":"library","name":"missing-purl","version":"1"},
                   {"type":"library","name":"a","version":"1","purl":"pkg:maven/x/a@1","bom-ref":"a",
                    "licenses":[{"license":{"id":"MIT"}}]},
                   {"type":"library","name":"b","version":"1","purl":"pkg:maven/x/b@1",
                    "licenses":[{"expression":"MIT OR Apache-2.0"}]},
                   {"type":"library","name":"c","version":"1","purl":"pkg:maven/x/c@1","licenses":[]}],
                 "dependencies":[{"ref":"a","dependsOn":["pkg:maven/x/b@1","unknown"]},{"ref":"pkg:maven/x/c@1"}]}
                """;

        List<String> warnings = new ArrayList<>();

        SbomDocument document = new SbomReader(warnings::add)
                .read(json.getBytes(StandardCharsets.UTF_8));

        assertThat(document.project()).isEmpty();

        assertThat(document.purl()).containsExactly(
                "pkg:maven/x/a@1",
                "pkg:maven/x/b@1",
                "pkg:maven/x/c@1");

        assertThat(document.licenseOf("pkg:maven/x/a@1"))
                .isEqualTo("MIT");

        assertThat(document.licenseOf("pkg:maven/x/b@1"))
                .isEqualTo("MIT OR Apache-2.0");

        assertThat(document.licenseOf("pkg:maven/x/c@1"))
                .isEqualTo("NOASSERTION");

        assertThat(document.dependenciesOf("pkg:maven/x/a@1"))
                .containsExactly("pkg:maven/x/b@1");

        assertThat(warnings).singleElement().asString()
                .contains("missing-purl")
                .contains("Azione:");
    }

    @Test
    @DisplayName("Il JSON non valido viene rifiutato indicando causa e azione correttiva")
    void invalidCycloneDx() {
        assertThatThrownBy(() ->
                new SbomReader(s -> { }).read(
                        "invalid json".getBytes(StandardCharsets.UTF_8)))
                .isInstanceOf(InvalidSbomException.class)
                .hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rnf-13")
    @DisplayName("PURL canonico, versione obbligatoria e rilevamento SNAPSHOT")
    void purl() {
        assertThat(Purl.canonicalize(" pkg:maven/x/a@1?type=jar "))
                .isEqualTo("pkg:maven/x/a@1?type=jar");

        assertThat(Purl.isValid("pkg:maven/x/a")).isFalse();
        assertThat(Purl.isValid("pkg:maven/x/a@")).isFalse();
        assertThat(Purl.isValid("invalid")).isFalse();
        assertThat(Purl.isValid(null)).isFalse();

        assertThatThrownBy(() -> Purl.canonicalize("invalid"))
                .isInstanceOf(InvalidPurlException.class);

        assertThat(Purl.isSnapshot("pkg:maven/x/a@1.0-SNAPSHOT")).isTrue();
        assertThat(Purl.isSnapshot("pkg:maven/x/a@1.0")).isFalse();
    }

    @Test
    @Tag("rf-03_01")
    @DisplayName("Ordinamento, conversione e soglia della gravità")
    void severity() {
        assertThat(Severity.from("Critical")).isEqualTo(Severity.CRITICAL);
        assertThat(Severity.from("unknown-value")).isEqualTo(Severity.UNKNOWN);
        assertThat(Severity.from(null)).isEqualTo(Severity.UNKNOWN);

        assertThat(Severity.HIGH.isAtLeast(Severity.HIGH)).isTrue();
        assertThat(Severity.MEDIUM.isAtLeast(Severity.HIGH)).isFalse();
        assertThat(Severity.NEGLIGIBLE.isAtLeast(Severity.LOW)).isFalse();
        assertThat(Severity.UNKNOWN.isReportable()).isFalse();
        assertThat(Severity.LOW.text()).isEqualTo("low");
    }

    @Test
    @DisplayName("SHA-256 in esadecimale minuscolo")
    void sha256() {
        assertThat(Sha256.sha256("abc".getBytes(StandardCharsets.UTF_8)))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    @Test
    @Tag("rf-06_04")
    @DisplayName("L'ordinamento topologico colloca le dipendenze prima dei dipendenti")
    void topologicalChain() {
        List<String> nodes = List.of("A", "B", "C", "D");

        Map<String, List<String>> dependencies = Map.of(
                "A", List.of("B"),
                "B", List.of("C"),
                "C", List.of("D"));

        assertThat(TopologicalSorter.sort(nodes, dependencies))
                .containsExactly("D", "C", "B", "A");
    }

    @Test
    @Tag("rf-06_04")
    @DisplayName("L'ordinamento topologico gestisce le dipendenze a diamante")
    void topologicalDiamond() {
        List<String> nodes = List.of("A", "B", "C", "D");

        Map<String, List<String>> dependencies = Map.of(
                "A", List.of("B", "C"),
                "B", List.of("D"),
                "C", List.of("D"));

        List<String> order = TopologicalSorter.sort(nodes, dependencies);

        assertThat(order).containsExactlyInAnyOrder("A", "B", "C", "D");

        assertThat(order.indexOf("D")).isLessThan(order.indexOf("B"));
        assertThat(order.indexOf("D")).isLessThan(order.indexOf("C"));
        assertThat(order.indexOf("B")).isLessThan(order.indexOf("A"));
        assertThat(order.indexOf("C")).isLessThan(order.indexOf("A"));
    }

    @Test
    @Tag("rf-06_04")
    @DisplayName("L'ordinamento topologico rifiuta le dipendenze circolari")
    void topologicalCycle() {
        List<String> nodes = List.of("A", "B", "C");

        Map<String, List<String>> dependencies = Map.of(
                "A", List.of("B"),
                "B", List.of("C"),
                "C", List.of("A"));

        assertThatThrownBy(() ->
                TopologicalSorter.sort(nodes, dependencies))
                .isInstanceOf(InvalidSbomException.class)
                .hasMessageContaining("ciclo")
                .hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rnf-29")
    @DisplayName("I metadati personali della SBOM originale non vengono conservati")
    void personalMetadataIsDiscarded() {
        String json = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.6",
                  "version": 1,
                  "metadata": {
                    "authors": [
                      {
                        "name": "Example Person",
                        "email": "person@example.com"
                      }
                    ],
                    "component": {
                      "type": "application",
                      "name": "app",
                      "version": "1",
                      "purl": "pkg:maven/x/app@1"
                    }
                  }
                }
                """;

        SbomDocument document = new SbomReader(s -> { })
                .read(json.getBytes(StandardCharsets.UTF_8));

        String result = new String(
                SbomWriter.write(document),
                StandardCharsets.UTF_8);

        assertThat(result)
                .contains("pkg:maven/x/app@1")
                .doesNotContain("Example Person")
                .doesNotContain("person@example.com")
                .doesNotContain("authors");
    }

    @Test
    @Tag("rf-01_04")
    @DisplayName("Tutte le licenze del componente vengono conservate in lettura e scrittura")
    void multipleLicenses() throws Exception {
        String json = """
                {
                  "bomFormat": "CycloneDX",
                  "specVersion": "1.7",
                  "version": 1,
                  "components": [
                    {
                      "type": "library",
                      "name": "example",
                      "version": "1",
                      "purl": "pkg:maven/x/example@1",
                      "licenses": [
                        {"license": {"id": "MIT"}},
                        {"license": {"id": "Apache-2.0"}},
                        {"license": {"id": "GPL-3.0-only"}}
                      ]
                    }
                  ]
                }
                """;

        SbomDocument document = new SbomReader(s -> { })
                .read(json.getBytes(StandardCharsets.UTF_8));

        assertThat(document.licenseOf("pkg:maven/x/example@1"))
                .isEqualTo("MIT; Apache-2.0; GPL-3.0-only");

        byte[] written = SbomWriter.write(document);

        var bom = new org.cyclonedx.parsers.JsonParser().parse(written);

        var items = bom.getComponents().get(0)
                .getLicenses().getItems();

        assertThat(items)
                .extracting(item -> item.getLicense().getName())
                .containsExactly("MIT", "Apache-2.0", "GPL-3.0-only");
    }

}
