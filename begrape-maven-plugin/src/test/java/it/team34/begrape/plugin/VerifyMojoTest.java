package it.team34.begrape.plugin;

import org.apache.maven.execution.MavenSession;
import org.apache.maven.model.Build;
import org.apache.maven.model.License;
import org.apache.maven.model.Model;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.MojoFailureException;
import org.apache.maven.project.DefaultProjectBuildingRequest;
import org.apache.maven.project.MavenProject;
import org.apache.maven.project.ProjectBuilder;
import org.apache.maven.project.ProjectBuildingException;
import org.apache.maven.project.ProjectBuildingResult;
import org.apache.maven.shared.dependency.graph.DependencyGraphBuilder;
import org.apache.maven.shared.dependency.graph.DependencyGraphBuilderException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/** Il Mojo con progetto e grafo simulati, nodo inesistente e Grype assente: nessuna rete. */
class VerifyMojoTest {

    @TempDir
    Path dir;

    VerifyMojo mojo() throws Exception {
        var graph = SbomGeneratorTest.graph();
        Model model = new Model();
        model.setGroupId("it.team34");
        model.setArtifactId("app");
        model.setVersion("1.0.0");
        License l = new License();
        l.setName("Apache-2.0");
        model.addLicense(l);
        Build build = new Build();
        build.setDirectory(dir.resolve("target").toString());
        model.setBuild(build);
        MavenProject project = new MavenProject(model);
        project.setFile(dir.resolve("pom.xml").toFile());
        project.setArtifact(graph.getArtifact());

        VerifyMojo m = new VerifyMojo();
        m.project = project;
        m.session = mock(MavenSession.class);
        when(m.session.getProjectBuildingRequest()).thenReturn(new DefaultProjectBuildingRequest());
        m.dependencyGraphBuilder = mock(DependencyGraphBuilder.class);
        when(m.dependencyGraphBuilder.buildDependencyGraph(any(), any())).thenReturn(graph);
        m.projectBuilder = mock(ProjectBuilder.class);
        ProjectBuildingResult result = mock(ProjectBuildingResult.class);
        MavenProject withLicense = new MavenProject(model.clone());
        when(result.getProject()).thenReturn(withLicense);
        when(m.projectBuilder.build(any(org.apache.maven.artifact.Artifact.class), anyBoolean(), any()))
                .thenReturn(result).thenThrow(new ProjectBuildingException("x", "pom illeggibile", (Throwable) null));
        m.nodeUrl = "http://127.0.0.1:1";
        m.grypePath = dir.resolve("grype-assente").toString();
        m.timeoutSeconds = 2;
        return m;
    }

    @Test
    @Tag("rf-04_01")
    @Tag("rf-01_01")
    @Tag("rf-04_04")
    @DisplayName("rf-01_01 rf-04_01 rf-04_04 il goal scrive target/begrape/bom.json e, senza registro con fail disattivo, prosegue")
    void continues() throws Exception {
        VerifyMojo m = mojo();
        m.failIfRegistryUnreachable = false;
        m.execute();
        String bom = Files.readString(dir.resolve("target/begrape/bom.json"), StandardCharsets.UTF_8);
        assertThat(bom).contains("\"specVersion\" : \"1.7\"").contains("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar")
                .contains("Apache-2.0");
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
    @DisplayName("Grafo non risolvibile: errore con azione correttiva")
    void unresolvableGraph() throws Exception {
        VerifyMojo m = mojo();
        when(m.dependencyGraphBuilder.buildDependencyGraph(any(), any())).thenThrow(new DependencyGraphBuilderException("manca x"));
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
