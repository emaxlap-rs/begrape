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
class VerificaMojoTest {

    @TempDir
    Path dir;

    VerificaMojo mojo() throws Exception {
        var grafo = GeneratoreSbomTest.grafo();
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
        MavenProject progetto = new MavenProject(model);
        progetto.setFile(dir.resolve("pom.xml").toFile());
        progetto.setArtifact(grafo.getArtifact());

        VerificaMojo m = new VerificaMojo();
        m.project = progetto;
        m.session = mock(MavenSession.class);
        when(m.session.getProjectBuildingRequest()).thenReturn(new DefaultProjectBuildingRequest());
        m.grafo = mock(DependencyGraphBuilder.class);
        when(m.grafo.buildDependencyGraph(any(), any())).thenReturn(grafo);
        m.progetti = mock(ProjectBuilder.class);
        ProjectBuildingResult risultato = mock(ProjectBuildingResult.class);
        MavenProject conLicenza = new MavenProject(model.clone());
        when(risultato.getProject()).thenReturn(conLicenza);
        when(m.progetti.build(any(org.apache.maven.artifact.Artifact.class), anyBoolean(), any()))
                .thenReturn(risultato).thenThrow(new ProjectBuildingException("x", "pom illeggibile", (Throwable) null));
        m.urlNodo = "http://127.0.0.1:1";
        m.percorsoGrype = dir.resolve("grype-assente").toString();
        m.timeoutSecondi = 2;
        return m;
    }

    @Test
    @Tag("rf-04_01")
    @Tag("rf-01_01")
    @Tag("rf-04_04")
    @DisplayName("rf-01_01 rf-04_01 rf-04_04 il goal scrive target/begrape/bom.json e, senza registro con fail disattivo, prosegue")
    void prosegue() throws Exception {
        VerificaMojo m = mojo();
        m.falliSeRegistroIrraggiungibile = false;
        m.execute();
        String bom = Files.readString(dir.resolve("target/begrape/bom.json"), StandardCharsets.UTF_8);
        assertThat(bom).contains("\"specVersion\" : \"1.7\"").contains("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar")
                .contains("Apache-2.0");
    }

    @Test
    @Tag("rf-04_04")
    @DisplayName("rf-04_04 registro irraggiungibile con il predefinito: MojoFailureException")
    void fallisce() throws Exception {
        VerificaMojo m = mojo();
        assertThatThrownBy(m::execute).isInstanceOf(MojoFailureException.class).hasMessageContaining("non risponde");
    }

    @Test
    @Tag("rf-04_03")
    @DisplayName("rf-04_03 parametro non valido: MojoExecutionException che nomina il parametro")
    void parametro() throws Exception {
        VerificaMojo m = mojo();
        m.soglia = "boh";
        assertThatThrownBy(m::execute).isInstanceOf(MojoExecutionException.class).hasMessageContaining("begrape.soglia");
    }

    @Test
    @DisplayName("Grafo non risolvibile: errore con azione correttiva")
    void grafoNonRisolvibile() throws Exception {
        VerificaMojo m = mojo();
        when(m.grafo.buildDependencyGraph(any(), any())).thenThrow(new DependencyGraphBuilderException("manca x"));
        assertThatThrownBy(m::execute).isInstanceOf(MojoExecutionException.class).hasMessageContaining("Azione:");
    }

    @Test
    @DisplayName("Cartella target non scrivibile: errore con azione correttiva")
    void targetNonScrivibile() throws Exception {
        VerificaMojo m = mojo();
        Files.writeString(dir.resolve("target"), "file al posto della cartella");
        assertThatThrownBy(m::execute).isInstanceOf(MojoExecutionException.class).hasMessageContaining("Azione:");
    }

    @Test
    @DisplayName("Fabbrica reale: costruisce gli adattatori dalla configurazione")
    void fabbricaReale() {
        var c = Configurazione.risolvi(new Configurazione.Grezza(null, null, null, null, null, "file:" + dir, null, null, null),
                java.util.Map.of(), dir);
        Fabbrica f = Fabbrica.reale(c);
        assertThat(f.archivio()).isInstanceOf(it.team34.begrape.archivio.ArchivioFileSystem.class);
        assertThat(f.scanner()).isInstanceOf(it.team34.begrape.scanner.ScannerGrype.class);
        assertThat(f.registro(java.util.Optional.empty())).isInstanceOf(it.team34.begrape.registro.ClientRegistroWeb3j.class);
    }
}
