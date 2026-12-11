package it.team34.begrape.plugin;

import it.team34.begrape.dominio.DocumentoSbom;
import it.team34.begrape.sbom.LettoreSbom;
import it.team34.begrape.sbom.ScrittoreSbom;
import org.apache.maven.artifact.Artifact;
import org.apache.maven.artifact.DefaultArtifact;
import org.apache.maven.artifact.handler.DefaultArtifactHandler;
import org.apache.maven.model.License;
import org.apache.maven.shared.dependency.graph.internal.DefaultDependencyNode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class GeneratoreSbomTest {

    static Artifact artefatto(String g, String a, String v, String classifier) {
        return new DefaultArtifact(g, a, v, "compile", "jar", classifier, new DefaultArtifactHandler("jar"));
    }

    static DefaultDependencyNode nodo(DefaultDependencyNode padre, Artifact a) {
        var n = new DefaultDependencyNode(padre, a, null, null, null);
        n.setChildren(new java.util.ArrayList<>());
        if (padre != null) {
            padre.getChildren().add(n);
        }
        return n;
    }

    /** app → core → api; app → api (diamante); app → lib:linux. */
    static DefaultDependencyNode grafo() {
        var app = nodo(null, artefatto("it.team34", "app", "1.0.0", null));
        var core = nodo(app, artefatto("org.apache.logging.log4j", "log4j-core", "2.14.1", null));
        nodo(core, artefatto("org.apache.logging.log4j", "log4j-api", "2.14.1", null));
        nodo(app, artefatto("org.apache.logging.log4j", "log4j-api", "2.14.1", null));
        nodo(app, artefatto("x", "lib", "2", "linux"));
        return app;
    }

    @Test
    @Tag("rf-01_01")
    @Tag("rf-01_04")
    @Tag("rnf-13")
    @DisplayName("rf-01_01 rf-01_04 rnf-13 un purl per artefatto, archi diretti, CycloneDX 1.7 rileggibile")
    void grafoInSbom() {
        DocumentoSbom d = GeneratoreSbom.daGrafo(grafo(), a -> a.getArtifactId().startsWith("log4j") ? "Apache-2.0" : "NOASSERTION");
        String app = "pkg:maven/it.team34/app@1.0.0?type=jar";
        String core = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar";
        String api = "pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1?type=jar";
        String lib = "pkg:maven/x/lib@2?classifier=linux&type=jar";
        assertThat(d.progetto()).contains(app);
        assertThat(d.purl()).containsExactly(app, core, api, lib);
        assertThat(d.dipendenzeDi(app)).containsExactly(core, api, lib);
        assertThat(d.dipendenzeDi(core)).containsExactly(api);
        assertThat(d.licenzaDi(core)).isEqualTo("Apache-2.0");

        byte[] json = ScrittoreSbom.scrivi(d);
        assertThat(new String(json, StandardCharsets.UTF_8)).contains("\"specVersion\" : \"1.7\"");
        DocumentoSbom riletto = new LettoreSbom(s -> { }).leggi(json);
        assertThat(riletto.purl()).containsExactlyInAnyOrderElementsOf(d.purl());
        assertThat(riletto.dipendenzeDi(app)).containsExactlyInAnyOrderElementsOf(d.dipendenzeDi(app));
    }

    @Test
    @Tag("rnf-29")
    @DisplayName("rnf-29 nessun dato personale nella SBOM generata")
    void senzaDatiPersonali() {
        String json = new String(ScrittoreSbom.scrivi(GeneratoreSbom.daGrafo(grafo(), a -> "MIT")), StandardCharsets.UTF_8);
        assertThat(json).doesNotContain("@ ").doesNotContain("authors").doesNotContain("contact")
                .doesNotContain("manufacturer").doesNotContainPattern("[\\w.]+@[\\w-]+\\.[a-z]{2,}");
    }

    @Test
    @DisplayName("Nome della licenza dal POM, NOASSERTION se assente")
    void licenza() {
        License l = new License();
        l.setName(" Apache-2.0 ");
        assertThat(VerificaMojo.nomeLicenza(List.of(l))).isEqualTo("Apache-2.0");
        assertThat(VerificaMojo.nomeLicenza(List.of())).isEqualTo("NOASSERTION");
        assertThat(VerificaMojo.nomeLicenza(null)).isEqualTo("NOASSERTION");
        assertThat(VerificaMojo.nomeLicenza(List.of(new License()))).isEqualTo("NOASSERTION");
    }
}
