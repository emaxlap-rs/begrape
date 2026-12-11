package it.team34.begrape.sbom;

import it.team34.begrape.dominio.DocumentoSbom;
import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.dominio.Purl;
import it.team34.begrape.errori.PurlNonValidoException;
import it.team34.begrape.errori.SbomNonValidaException;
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

    static final String APP = "pkg:maven/it.team34/app@1.0.0?type=jar";
    static final String LOG = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar";
    static final String API = "pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1?type=jar";

    static DocumentoSbom esempio() {
        Map<String, String> lic = new LinkedHashMap<>();
        lic.put(APP, "NOASSERTION");
        lic.put(LOG, "Apache-2.0");
        lic.put(API, "Apache-2.0");
        return new DocumentoSbom(Optional.of(APP), lic, Map.of(APP, List.of(LOG), LOG, List.of(API)));
    }

    @Test
    @Tag("rf-01_01")
    @Tag("rf-01_04")
    @Tag("rnf-26")
    @DisplayName("rf-01_01 rf-01_04 rnf-26 CycloneDX 1.7 in JSON: scrittura e rilettura conservano componenti e archi")
    void andataERitorno() {
        byte[] json = ScrittoreSbom.scrivi(esempio());
        String testo = new String(json, StandardCharsets.UTF_8);
        assertThat(testo).contains("\"specVersion\" : \"1.7\"").contains("\"bomFormat\" : \"CycloneDX\"");
        DocumentoSbom letto = new LettoreSbom(s -> { }).leggi(json);
        assertThat(letto.progetto()).contains(APP);
        assertThat(letto.purl()).containsExactlyInAnyOrder(APP, LOG, API);
        assertThat(letto.dipendenzeDi(APP)).containsExactly(LOG);
        assertThat(letto.dipendenzeDi(LOG)).containsExactly(API);
        assertThat(letto.licenzaDi(LOG)).isEqualTo("Apache-2.0");
        assertThat(letto.licenzaDi(APP)).isEqualTo("NOASSERTION");
    }

    @Test
    @Tag("rnf-29")
    @DisplayName("rnf-29 la SBOM scritta non contiene dati personali")
    void senzaDatiPersonali() {
        String testo = new String(ScrittoreSbom.scrivi(esempio()), StandardCharsets.UTF_8);
        assertThat(testo).doesNotContain("@ ").doesNotContain("authors").doesNotContain("contact")
                .doesNotContain("manufacturer").doesNotContainPattern("[\\w.]+@[\\w-]+\\.[a-z]{2,}");
    }

    @Test
    @Tag("rnf-13")
    @DisplayName("rnf-13 componenti senza purl valido esclusi con avviso; licenze lette da id o espressione")
    void componentiSenzaPurl() {
        String json = """
                {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
                 "components":[
                   {"type":"library","name":"senza","version":"1"},
                   {"type":"library","name":"a","version":"1","purl":"pkg:maven/x/a@1","bom-ref":"a",
                    "licenses":[{"license":{"id":"MIT"}}]},
                   {"type":"library","name":"b","version":"1","purl":"pkg:maven/x/b@1",
                    "licenses":[{"expression":"MIT OR Apache-2.0"}]},
                   {"type":"library","name":"c","version":"1","purl":"pkg:maven/x/c@1","licenses":[]}],
                 "dependencies":[{"ref":"a","dependsOn":["pkg:maven/x/b@1","ignoto"]},{"ref":"pkg:maven/x/c@1"}]}
                """;
        List<String> avvisi = new ArrayList<>();
        DocumentoSbom d = new LettoreSbom(avvisi::add).leggi(json.getBytes());
        assertThat(d.progetto()).isEmpty();
        assertThat(d.purl()).containsExactly("pkg:maven/x/a@1", "pkg:maven/x/b@1", "pkg:maven/x/c@1");
        assertThat(d.licenzaDi("pkg:maven/x/a@1")).isEqualTo("MIT");
        assertThat(d.licenzaDi("pkg:maven/x/b@1")).isEqualTo("MIT OR Apache-2.0");
        assertThat(d.licenzaDi("pkg:maven/x/c@1")).isEqualTo("NOASSERTION");
        assertThat(d.dipendenzeDi("pkg:maven/x/a@1")).containsExactly("pkg:maven/x/b@1");
        assertThat(avvisi).singleElement().asString().contains("senza").contains("Azione:");
    }

    @Test
    @DisplayName("Un documento che non è CycloneDX viene rifiutato con causa e azione")
    void nonCycloneDx() {
        assertThatThrownBy(() -> new LettoreSbom(s -> { }).leggi("non json".getBytes()))
                .isInstanceOf(SbomNonValidaException.class).hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rnf-13")
    @DisplayName("rnf-13 purl canonico, versione obbligatoria, SNAPSHOT riconosciuti")
    void purl() {
        assertThat(Purl.canonico(" pkg:maven/x/a@1?type=jar ")).isEqualTo("pkg:maven/x/a@1?type=jar");
        assertThat(Purl.valido("pkg:maven/x/a")).isFalse();
        assertThat(Purl.valido("pkg:maven/x/a@")).isFalse();
        assertThat(Purl.valido("ciao")).isFalse();
        assertThat(Purl.valido(null)).isFalse();
        assertThatThrownBy(() -> Purl.canonico("ciao")).isInstanceOf(PurlNonValidoException.class);
        assertThat(Purl.snapshot("pkg:maven/x/a@1.0-SNAPSHOT")).isTrue();
        assertThat(Purl.snapshot("pkg:maven/x/a@1.0")).isFalse();
    }

    @Test
    @Tag("rf-03_01")
    @DisplayName("rf-03_01 gravità: ordine, conversione tollerante, soglia")
    void gravita() {
        assertThat(Gravita.da("Critical")).isEqualTo(Gravita.CRITICAL);
        assertThat(Gravita.da("boh")).isEqualTo(Gravita.UNKNOWN);
        assertThat(Gravita.da(null)).isEqualTo(Gravita.UNKNOWN);
        assertThat(Gravita.HIGH.almeno(Gravita.HIGH)).isTrue();
        assertThat(Gravita.MEDIUM.almeno(Gravita.HIGH)).isFalse();
        assertThat(Gravita.NEGLIGIBLE.almeno(Gravita.LOW)).isFalse();
        assertThat(Gravita.UNKNOWN.segnalabile()).isFalse();
        assertThat(Gravita.LOW.testo()).isEqualTo("low");
    }

    @Test
    @DisplayName("SHA-256 in esadecimale minuscolo")
    void impronta() {
        assertThat(Impronta.sha256("abc".getBytes()))
                .isEqualTo("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }
}
