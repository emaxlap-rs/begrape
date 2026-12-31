package it.team34.begrape.plugin;

import it.team34.begrape.sbom.SbomReader;
import it.team34.begrape.sbom.SbomWriter;
import it.team34.begrape.types.SbomDocument;
import org.apache.maven.model.License;
import org.eclipse.aether.artifact.Artifact;
import org.eclipse.aether.artifact.DefaultArtifact;
import org.eclipse.aether.graph.DefaultDependencyNode;
import org.eclipse.aether.graph.Dependency;
import org.eclipse.aether.util.graph.transformer.ConflictResolver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class SbomGeneratorTest {

    static final String APP = "pkg:maven/it.team34/app@1.0.0?type=jar";
    static final String CORE = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar";
    static final String API = "pkg:maven/org.apache.logging.log4j/log4j-api@2.14.1?type=jar";
    static final String HELPER = "pkg:maven/org.apache.logging.log4j/log4j-helper@1.0.0?type=jar";
    static final String LIB = "pkg:maven/x/lib@2?classifier=linux&type=jar";

    static Artifact artifact(String g, String a, String v, String classifier) {
        return new DefaultArtifact(g, a, classifier == null ? "" : classifier, "jar", v);
    }

    static DefaultDependencyNode root(Artifact artifact) {
        return new DefaultDependencyNode(artifact);
    }

    static DefaultDependencyNode addChild(DefaultDependencyNode parent, Artifact artifact, String scope) {
        var child = new DefaultDependencyNode(new Dependency(artifact, scope));
        var children = new ArrayList<>(parent.getChildren());
        children.add(child);
        parent.setChildren(children);
        return child;
    }

    static DefaultDependencyNode addOmitted(DefaultDependencyNode parent, Artifact artifact, String scope,
                                            DefaultDependencyNode winner) {
        var child = addChild(parent, artifact, scope);
        child.setData(ConflictResolver.NODE_DATA_WINNER, winner);
        return child;
    }

    /**
     * Struttura verbose restituita da Maven Resolver:
     * app → core → api (omesso, winner = app → api, senza figli);
     * app → api → helper (runtime);
     * app → lib:linux;
     * app → test-dep → test-transitive, app → provided-dep, app → system-dep (da escludere).
     */
    static DefaultDependencyNode graph() {
        var app = root(artifact("it.team34", "app", "1.0.0", null));
        var core = addChild(app, artifact("org.apache.logging.log4j", "log4j-core", "2.14.1", null), "compile");
        var api = addChild(app, artifact("org.apache.logging.log4j", "log4j-api", "2.14.1", null), "compile");
        addOmitted(core, artifact("org.apache.logging.log4j", "log4j-api", "2.14.1", null), "compile", api);
        addChild(api, artifact("org.apache.logging.log4j", "log4j-helper", "1.0.0", null), "runtime");
        addChild(app, artifact("x", "lib", "2", "linux"), "compile");
        var testDep = addChild(app, artifact("org.junit.jupiter", "junit-jupiter", "5.10.0", null), "test");
        addChild(testDep, artifact("org.junit.jupiter", "junit-jupiter-api", "5.10.0", null), "compile");
        addChild(app, artifact("jakarta.servlet", "jakarta.servlet-api", "6.0.0", null), "provided");
        addChild(app, artifact("local", "sys-lib", "1.0", null), "system");
        return app;
    }

    @Test
    @Tag("rf-01_01")
    @Tag("rf-01_04")
    @Tag("rnf-13")
    @DisplayName("rf-01_01 rf-01_04 rnf-13 grafo a diamante verbose: archi condivisi, figli del vincitore e CycloneDX 1.7")
    void graphToSbom() {
        SbomDocument doc = SbomGenerator.fromGraph(graph(),
                a -> a.getArtifactId().startsWith("log4j") ? "Apache-2.0" : "NOASSERTION");
        assertThat(doc.project()).contains(APP);
        assertThat(doc.purl()).containsExactly(APP, CORE, API, HELPER, LIB);
        assertThat(doc.dependenciesOf(APP)).containsExactly(CORE, API, LIB);
        assertThat(doc.dependenciesOf(CORE)).containsExactly(API);
        assertThat(doc.dependenciesOf(API)).containsExactly(HELPER);
        assertThat(doc.licenseOf(CORE)).isEqualTo("Apache-2.0");

        byte[] json = SbomWriter.write(doc);
        assertThat(new String(json, StandardCharsets.UTF_8)).contains("\"specVersion\" : \"1.7\"");
        SbomDocument reread = new SbomReader(s -> { }).read(json);
        assertThat(reread.purl()).containsExactlyInAnyOrderElementsOf(doc.purl());
        assertThat(reread.dependenciesOf(APP)).containsExactlyInAnyOrderElementsOf(doc.dependenciesOf(APP));
        assertThat(reread.dependenciesOf(CORE)).containsExactly(API);
        assertThat(reread.dependenciesOf(API)).containsExactly(HELPER);
    }

    @Test
    @Tag("rf-01_04")
    @DisplayName("rf-01_04 conflitto di versione: l'arco punta alla versione vincente")
    void conflictWinnerUsed() {
        var app = root(artifact("it.team34", "app", "1.0.0", null));
        var midA = addChild(app, artifact("it.team34", "mid-a", "1.0.0", null), "compile");
        var winner = addChild(midA, artifact("it.team34", "shared", "1.0.0", null), "compile");
        var midB = addChild(app, artifact("it.team34", "mid-b", "1.0.0", null), "compile");
        addOmitted(midB, artifact("it.team34", "shared", "2.0.0", null), "compile", winner);

        SbomDocument doc = SbomGenerator.fromGraph(app, a -> "MIT");
        String shared1 = "pkg:maven/it.team34/shared@1.0.0?type=jar";
        String shared2 = "pkg:maven/it.team34/shared@2.0.0?type=jar";
        assertThat(doc.purl()).contains(shared1).doesNotContain(shared2);
        assertThat(doc.dependenciesOf("pkg:maven/it.team34/mid-b@1.0.0?type=jar")).containsExactly(shared1);
    }

    @Test
    @Tag("rf-01_01")
    @DisplayName("rf-01_01 include solo scope compile e runtime, esclusi nodi il cui vincitore non è runtime")
    void scopeFiltering() {
        var app = root(artifact("it.team34", "app", "1.0.0", null));
        var runtimeDep = addChild(app, artifact("it.team34", "rt", "1.0.0", null), "runtime");
        var providedWinner = addChild(app, artifact("it.team34", "prov", "1.0.0", null), "provided");
        addOmitted(runtimeDep, artifact("it.team34", "prov", "1.0.0", null), "compile", providedWinner);
        addChild(app, artifact("it.team34", "tst", "1.0.0", null), "test");
        addChild(app, artifact("it.team34", "sys", "1.0.0", null), "system");

        SbomDocument doc = SbomGenerator.fromGraph(app, a -> "MIT");
        assertThat(doc.purl()).containsExactly(APP, "pkg:maven/it.team34/rt@1.0.0?type=jar");
        assertThat(doc.dependenciesOf("pkg:maven/it.team34/rt@1.0.0?type=jar")).isEmpty();
    }

    @Test
    @DisplayName("Un ciclo nel grafo non causa ricorsione infinita")
    void cycleDoesNotLoop() {
        var app = root(artifact("it.team34", "app", "1.0.0", null));
        var a = addChild(app, artifact("it.team34", "a", "1.0.0", null), "compile");
        var b = addChild(a, artifact("it.team34", "b", "1.0.0", null), "compile");
        addOmitted(b, artifact("it.team34", "a", "1.0.0", null), "compile", a);

        SbomDocument doc = SbomGenerator.fromGraph(app, x -> "MIT");
        assertThat(doc.dependenciesOf("pkg:maven/it.team34/a@1.0.0?type=jar"))
                .containsExactly("pkg:maven/it.team34/b@1.0.0?type=jar");
        assertThat(doc.dependenciesOf("pkg:maven/it.team34/b@1.0.0?type=jar"))
                .containsExactly("pkg:maven/it.team34/a@1.0.0?type=jar");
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

    static List<License> licenses(String... names) {
        return Arrays.stream(names).map(name -> {
            License l = new License();
            l.setName(name);
            return l;
        }).toList();
    }

    @Test
    @Tag("rf-06_01")
    @DisplayName("rf-06_01 tutte le licenze del POM vengono unite con \"; \" nell'ordine dichiarato")
    void multipleLicenses() {
        assertThat(VerifyMojo.licenseName(licenses("MIT", "Apache-2.0"))).isEqualTo("MIT; Apache-2.0");
        assertThat(VerifyMojo.licenseName(licenses("GPL-2.0-only", "Apache-2.0", "MIT")))
                .isEqualTo("GPL-2.0-only; Apache-2.0; MIT");
        assertThat(VerifyMojo.licenseName(licenses("  MIT ", "\n\tApache License, Version 2.0\n")))
                .isEqualTo("MIT; Apache License, Version 2.0");
    }

    @Test
    @Tag("rf-06_01")
    @DisplayName("rf-06_01 i nomi di licenza nulli, vuoti o di soli spazi vengono ignorati")
    void blankLicenseNames() {
        assertThat(VerifyMojo.licenseName(licenses(null, "MIT"))).isEqualTo("MIT");
        assertThat(VerifyMojo.licenseName(licenses("", "MIT", "   ", "Apache-2.0", null)))
                .isEqualTo("MIT; Apache-2.0");
        assertThat(VerifyMojo.licenseName(licenses(null, "", " \t\n "))).isEqualTo("NOASSERTION");
    }
}
