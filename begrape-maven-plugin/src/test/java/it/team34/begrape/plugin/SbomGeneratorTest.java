package it.team34.begrape.plugin;

import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.sbom.SbomReader;
import it.team34.begrape.sbom.SbomWriter;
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

class SbomGeneratorTest {

    static Artifact artifact(String g, String a, String v, String classifier) {
        return new DefaultArtifact(g, a, v, "compile", "jar", classifier, new DefaultArtifactHandler("jar"));
    }

    static DefaultDependencyNode node(DefaultDependencyNode parent, Artifact artifact) {
        var n = new DefaultDependencyNode(parent, artifact, null, null, null);
        n.setChildren(new java.util.ArrayList<>());
        if (parent != null) {
            parent.getChildren().add(n);
        }
        return n;
    }

    /** app → core → api; app → api (diamante); app → lib:linux. */
    static DefaultDependencyNode graph() {
        var app = node(null, artifact("it.team34", "app", "1.0.0", null));
        var core = node(app, artifact("org.apache.logging.log4j", "log4j-core", "2.14.1", null));
        node(core, artifact("org.apache.logging.log4j", "log4j-api", "2.14.1", null));
        node(app, artifact("org.apache.logging.log4j", "log4j-api", "2.14.1", null));
        node(app, artifact("x", "lib", "2", "linux"));
        return app;
    }

    @Test
    @Tag("rf-01_01")
    @Tag("rf-01_04")
    @Tag("rnf-13")
    @DisplayName("rf-01_01 rf-01_04 rnf-13 un purl per artefatto, archi diretti, CycloneDX 1.7 rileggibile")
    void graphToSbom() {
        SbomDocument doc = SbomGenerator.fromGraph(graph(), a -> a.getArtifactId().startsWith("log4j") ? "Apache-2.0" : "NOASSERTION");
        String app = "pkg:maven/it.team34/app@1.0.0?type=jar";
        String core = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar";
        String api = "pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1?type=jar";
        String lib = "pkg:maven/x/lib@2?classifier=linux&type=jar";
        assertThat(doc.project()).contains(app);
        assertThat(doc.purl()).containsExactly(app, core, api, lib);
        assertThat(doc.dependenciesOf(app)).containsExactly(core, api, lib);
        assertThat(doc.dependenciesOf(core)).containsExactly(api);
        assertThat(doc.licenseOf(core)).isEqualTo("Apache-2.0");

        byte[] json = SbomWriter.write(doc);
        assertThat(new String(json, StandardCharsets.UTF_8)).contains("\"specVersion\" : \"1.7\"");
        SbomDocument reread = new SbomReader(s -> { }).read(json);
        assertThat(reread.purl()).containsExactlyInAnyOrderElementsOf(doc.purl());
        assertThat(reread.dependenciesOf(app)).containsExactlyInAnyOrderElementsOf(doc.dependenciesOf(app));
    }

    @Test
    @Tag("rnf-29")
    @DisplayName("rnf-29 nessun dato personale nella SBOM generata")
    void noPersonalData() {
        String json = new String(SbomWriter.write(SbomGenerator.fromGraph(graph(), a -> "MIT")), StandardCharsets.UTF_8);
        assertThat(json).doesNotContain("@ ").doesNotContain("authors").doesNotContain("contact")
                .doesNotContain("manufacturer").doesNotContainPattern("[\\w.]+@[\\w-]+\\.[a-z]{2,}");
    }

    @Test
    @DisplayName("Nome della licenza dal POM, NOASSERTION se assente")
    void license() {
        License l = new License();
        l.setName(" Apache-2.0 ");
        assertThat(VerifyMojo.licenseName(List.of(l))).isEqualTo("Apache-2.0");
        assertThat(VerifyMojo.licenseName(List.of())).isEqualTo("NOASSERTION");
        assertThat(VerifyMojo.licenseName(null)).isEqualTo("NOASSERTION");
        assertThat(VerifyMojo.licenseName(List.of(new License()))).isEqualTo("NOASSERTION");
    }
}
