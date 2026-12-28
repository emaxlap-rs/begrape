package it.team34.begrape.plugin;

import it.team34.begrape.sbom.SbomReader;
import it.team34.begrape.types.SbomDocument;
import org.apache.maven.RepositoryUtils;
import org.apache.maven.artifact.Artifact;
import org.apache.maven.execution.MavenSession;
import org.apache.maven.model.Build;
import org.apache.maven.model.Dependency;
import org.apache.maven.model.License;
import org.apache.maven.model.Model;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.MojoFailureException;
import org.apache.maven.project.DefaultProjectBuildingRequest;
import org.apache.maven.project.MavenProject;
import org.apache.maven.project.ProjectBuilder;
import org.apache.maven.project.ProjectBuildingException;
import org.apache.maven.project.ProjectBuildingResult;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.parsers.JsonParser;
import org.eclipse.aether.DefaultRepositorySystemSession;
import org.eclipse.aether.RepositorySystem;
import org.eclipse.aether.RepositorySystemSession;
import org.eclipse.aether.collection.CollectRequest;
import org.eclipse.aether.collection.CollectResult;
import org.eclipse.aether.collection.DependencyCollectionException;
import org.eclipse.aether.util.graph.transformer.ConflictResolver;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.mockito.ArgumentCaptor;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/** Il Mojo con progetto e grafo simulati, nodo inesistente e Grype assente: nessuna rete. */
class VerifyMojoTest {

    @TempDir
    Path dir;

    VerifyMojo mojo() throws Exception {
        return configure(new VerifyMojo());
    }

    VerifyMojo configure(VerifyMojo m) throws Exception {
        var graph = SbomGeneratorTest.graph();
        Model model = new Model();
        model.setGroupId("it.team34");
        model.setArtifactId("app");
        model.setVersion("1.0.0");
        License projectLicense = new License();
        projectLicense.setName("MIT");
        model.addLicense(projectLicense);
        Dependency coreDep = new Dependency();
        coreDep.setGroupId("org.apache.logging.log4j");
        coreDep.setArtifactId("log4j-core");
        coreDep.setVersion("2.14.1");
        model.addDependency(coreDep);
        Build build = new Build();
        build.setDirectory(dir.resolve("target").toString());
        model.setBuild(build);
        MavenProject project = new MavenProject(model);
        project.setFile(dir.resolve("pom.xml").toFile());
        project.setArtifact(RepositoryUtils.toArtifact(graph.getArtifact()));

        m.project = project;
        m.session = mock(MavenSession.class);
        when(m.session.getProjectBuildingRequest()).thenReturn(new DefaultProjectBuildingRequest());
        when(m.session.getRepositorySession()).thenReturn(new DefaultRepositorySystemSession());
        m.repositorySystem = mock(RepositorySystem.class);
        CollectResult collectResult = new CollectResult(new CollectRequest());
        collectResult.setRoot(graph);
        when(m.repositorySystem.collectDependencies(any(), any())).thenReturn(collectResult);
        m.projectBuilder = mock(ProjectBuilder.class);
        when(m.projectBuilder.build(any(Artifact.class), anyBoolean(), any())).thenAnswer(inv -> {
            Artifact a = inv.getArgument(0);
            if ("log4j-api".equals(a.getArtifactId())) {
                throw new ProjectBuildingException("x", "pom illeggibile", (Throwable) null);
            }
            Model depModel = new Model();
            License depLicense = new License();
            depLicense.setName("log4j-core".equals(a.getArtifactId()) ? "Apache-2.0" : "BSD-3-Clause");
            depModel.addLicense(depLicense);
            ProjectBuildingResult result = mock(ProjectBuildingResult.class);
            when(result.getProject()).thenReturn(new MavenProject(depModel));
            return result;
        });
        m.nodeUrl = "http://127.0.0.1:1";
        m.grypePath = dir.resolve("grype-assente").toString();
        m.timeoutSeconds = 2;
        return m;
    }

    @Test
    @Tag("rf-04_01")
    @Tag("rf-01_01")
    @Tag("rf-01_04")
    @Tag("rf-04_04")
    @DisplayName("rf-01_01 rf-01_04 rf-04_01 rf-04_04 scrive bom.json con archi condivisi, scope filtrati e licenze distinte")
    void continues() throws Exception {
        VerifyMojo m = mojo();
        m.failIfRegistryUnreachable = false;
        m.execute();

        var sessionCaptor = ArgumentCaptor.forClass(RepositorySystemSession.class);
        var requestCaptor = ArgumentCaptor.forClass(CollectRequest.class);
        verify(m.repositorySystem).collectDependencies(sessionCaptor.capture(), requestCaptor.capture());
        assertThat(sessionCaptor.getValue().getConfigProperties().get(ConflictResolver.CONFIG_PROP_VERBOSE))
                .isEqualTo(Boolean.TRUE);
        assertThat(requestCaptor.getValue().getRootArtifact().getArtifactId()).isEqualTo("app");
        assertThat(requestCaptor.getValue().getDependencies())
                .extracting(d -> d.getArtifact().getArtifactId()).containsExactly("log4j-core");

        byte[] bytes = Files.readAllBytes(dir.resolve("target/begrape/bom.json"));
        String bom = new String(bytes, StandardCharsets.UTF_8);
        assertThat(bom).contains("\"specVersion\" : \"1.7\"");

        SbomDocument doc = new SbomReader(s -> { }).read(bytes);
        assertThat(doc.purl()).containsExactlyInAnyOrder(
                SbomGeneratorTest.APP, SbomGeneratorTest.CORE, SbomGeneratorTest.API,
                SbomGeneratorTest.HELPER, SbomGeneratorTest.LIB);
        assertThat(doc.dependenciesOf(SbomGeneratorTest.CORE)).containsExactly(SbomGeneratorTest.API);
        assertThat(doc.dependenciesOf(SbomGeneratorTest.API)).containsExactly(SbomGeneratorTest.HELPER);
        assertThat(doc.licenseOf(SbomGeneratorTest.APP)).isEqualTo("MIT");
        assertThat(doc.licenseOf(SbomGeneratorTest.CORE)).isEqualTo("Apache-2.0");
        assertThat(doc.licenseOf(SbomGeneratorTest.API)).isEqualTo("NOASSERTION");
        assertThat(doc.licenseOf(SbomGeneratorTest.LIB)).isEqualTo("BSD-3-Clause");
    }

    @Test
    @Tag("rf-01_01")
    @Tag("rf-06_01")
    @DisplayName("rf-06_01 bom.json riporta separatamente tutte le licenze del progetto e delle dipendenze")
    void writesAllLicenses() throws Exception {
        VerifyMojo m = mojo();
        m.failIfRegistryUnreachable = false;
        m.project.setLicenses(SbomGeneratorTest.licenses(" ", "MIT", " Apache-2.0 "));
        when(m.projectBuilder.build(any(Artifact.class), anyBoolean(), any())).thenAnswer(inv -> {
            Model model = new Model();
            model.setLicenses(switch (((Artifact) inv.getArgument(0)).getArtifactId()) {
                case "log4j-core" -> SbomGeneratorTest.licenses("EPL-2.0", "GPL-2.0-only", "BSD-3-Clause");
                case "log4j-api" -> SbomGeneratorTest.licenses(null, "", "  ");
                default -> List.of();
            });
            ProjectBuildingResult result = mock(ProjectBuildingResult.class);
            when(result.getProject()).thenReturn(new MavenProject(model));
            return result;
        });
        m.execute();

        byte[] bytes = Files.readAllBytes(dir.resolve("target/begrape/bom.json"));
        Bom bom = new JsonParser().parse(bytes);
        assertThat(licenseNames(bom.getMetadata().getComponent())).containsExactly("MIT", "Apache-2.0");
        assertThat(licenseNames(component(bom, SbomGeneratorTest.CORE)))
                .containsExactly("EPL-2.0", "GPL-2.0-only", "BSD-3-Clause");
        assertThat(licenseNames(component(bom, SbomGeneratorTest.API))).isEmpty();

        SbomDocument doc = new SbomReader(s -> { }).read(bytes);
        assertThat(doc.licenseOf(SbomGeneratorTest.APP)).isEqualTo("MIT; Apache-2.0");
        assertThat(doc.licenseOf(SbomGeneratorTest.CORE)).isEqualTo("EPL-2.0; GPL-2.0-only; BSD-3-Clause");
        assertThat(doc.licenseOf(SbomGeneratorTest.API)).isEqualTo("NOASSERTION");
        assertThat(doc.licenseOf(SbomGeneratorTest.LIB)).isEqualTo("NOASSERTION");
    }

    private static Component component(Bom bom, String purl) {
        return bom.getComponents().stream().filter(c -> purl.equals(c.getPurl())).findFirst().orElseThrow();
    }

    /** Una voce per ogni licenza presente nel JSON: i nomi uniti in un'unica voce farebbero fallire il confronto. */
    private static List<String> licenseNames(Component c) {
        return c.getLicenses() == null || c.getLicenses().getItems() == null ? List.of()
                : c.getLicenses().getItems().stream().map(item -> item.getLicense().getId() != null
                        ? item.getLicense().getId() : item.getLicense().getName()).toList();
    }

    @Test
    @Tag("rf-04_04")
    @DisplayName("rf-04_04 registro irraggiungibile con il predefinito: MojoFailureException")
    void failsByDefault() throws Exception {
        VerifyMojo m = mojo();
        assertThatThrownBy(m::execute).isInstanceOf(MojoFailureException.class).hasMessageContaining("non risponde");
    }

    @Test
    @Tag("rf-04_03")
    @DisplayName("rf-04_03 parametro non valido: MojoExecutionException che nomina il parametro")
    void invalidParameter() throws Exception {
        VerifyMojo m = mojo();
        m.threshold = "boh";
        assertThatThrownBy(m::execute).isInstanceOf(MojoExecutionException.class).hasMessageContaining("begrape.threshold");
    }

    @Test
    @Tag("rf-04_01")
    @DisplayName("rf-04_01 soglia superata: MojoFailureException con il riepilogo del flusso")
    void failsWhenThresholdExceeded() throws Exception {
        VerifyMojo m = configure(new VerifyMojo() {
            @Override
            VerificationFlow.Outcome runFlow(PluginConfiguration config, SbomDocument sbom, byte[] bom) {
                return new VerificationFlow.Outcome(true,
                        "1 vulnerabilità con gravità ≥ high: [CVE-2021-44228 su " + SbomGeneratorTest.CORE + "]",
                        List.of(), List.of(), List.of(), false);
            }
        });
        assertThatThrownBy(m::execute)
                .isInstanceOf(MojoFailureException.class)
                .hasMessageContaining("build fallita")
                .hasMessageContaining("CVE-2021-44228")
                .hasMessageContaining("log4j-core");
    }

    @Test
    @DisplayName("Grafo non risolvibile: errore con azione correttiva")
    void unresolvableGraph() throws Exception {
        VerifyMojo m = mojo();
        when(m.repositorySystem.collectDependencies(any(), any()))
                .thenThrow(new DependencyCollectionException(new CollectResult(new CollectRequest()), "manca x"));
        assertThatThrownBy(m::execute).isInstanceOf(MojoExecutionException.class).hasMessageContaining("Azione:");
    }

    @Test
    @DisplayName("Cartella target non scrivibile: errore con azione correttiva")
    void unwritableTarget() throws Exception {
        VerifyMojo m = mojo();
        Files.writeString(dir.resolve("target"), "file al posto della cartella");
        assertThatThrownBy(m::execute).isInstanceOf(MojoExecutionException.class).hasMessageContaining("Azione:");
    }

    @Test
    @DisplayName("Fabbrica reale: costruisce gli adattatori dalla configurazione")
    void realFactory() {
        var c = PluginConfiguration.resolve(new PluginConfiguration.Raw(null, null, null, null, null, "file:" + dir, null, null, null),
                java.util.Map.of(), dir);
        AdapterFactory f = AdapterFactory.real(c);
        assertThat(f.archive()).isInstanceOf(it.team34.begrape.archive.FileSystemArchive.class);
        assertThat(f.scanner()).isInstanceOf(it.team34.begrape.scanner.GrypeScanner.class);
        assertThat(f.registry(java.util.Optional.empty())).isInstanceOf(it.team34.begrape.registry.Web3jRegistryClient.class);
    }
}
