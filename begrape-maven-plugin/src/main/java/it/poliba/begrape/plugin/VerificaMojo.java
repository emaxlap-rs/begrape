package it.poliba.begrape.plugin;

import it.poliba.begrape.dominio.DocumentoSbom;
import it.poliba.begrape.errori.BeGrapeException;
import it.poliba.begrape.sbom.LettoreSbom;
import it.poliba.begrape.sbom.ScrittoreSbom;
import org.apache.maven.artifact.Artifact;
import org.apache.maven.artifact.resolver.filter.ScopeArtifactFilter;
import org.apache.maven.execution.MavenSession;
import org.apache.maven.model.License;
import org.apache.maven.plugin.AbstractMojo;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugin.MojoFailureException;
import org.apache.maven.plugins.annotations.Component;
import org.apache.maven.plugins.annotations.LifecyclePhase;
import org.apache.maven.plugins.annotations.Mojo;
import org.apache.maven.plugins.annotations.Parameter;
import org.apache.maven.plugins.annotations.ResolutionScope;
import org.apache.maven.project.DefaultProjectBuildingRequest;
import org.apache.maven.project.MavenProject;
import org.apache.maven.project.ProjectBuilder;
import org.apache.maven.project.ProjectBuildingException;
import org.apache.maven.project.ProjectBuildingRequest;
import org.apache.maven.shared.dependency.graph.DependencyGraphBuilder;
import org.apache.maven.shared.dependency.graph.DependencyGraphBuilderException;
import org.apache.maven.shared.dependency.graph.DependencyNode;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * {@code begrape:verifica}: genera la SBOM CycloneDX 1.7, la confronta con il registro e con Grype e fa fallire la
 * build oltre la soglia (rf-01_01, rf-03_*, rf-04_01). Il lavoro lo fa {@link FlussoVerifica}.
 */
@Mojo(name = "verifica", defaultPhase = LifecyclePhase.VERIFY, requiresDependencyResolution = ResolutionScope.RUNTIME,
        threadSafe = true)
public class VerificaMojo extends AbstractMojo {

    @Parameter(defaultValue = "${project}", readonly = true, required = true)
    MavenProject project;

    @Parameter(defaultValue = "${session}", readonly = true, required = true)
    MavenSession session;

    @Parameter(property = "begrape.soglia")
    String soglia;
    @Parameter(property = "begrape.urlNodo")
    String urlNodo;
    @Parameter(property = "begrape.indirizzoRegistro")
    String indirizzoRegistro;
    @Parameter(property = "begrape.falliSeRegistroIrraggiungibile")
    Boolean falliSeRegistroIrraggiungibile;
    @Parameter(property = "begrape.percorsoGrype")
    String percorsoGrype;
    @Parameter(property = "begrape.urlIpfs")
    String urlIpfs;
    @Parameter(property = "begrape.timeoutSecondi")
    Integer timeoutSecondi;
    @Parameter(property = "begrape.fileChiaveRegistrante")
    String fileChiaveRegistrante;
    @Parameter(property = "begrape.fileChiaveSegnalatore")
    String fileChiaveSegnalatore;

    @Component
    DependencyGraphBuilder grafo;

    @Component
    ProjectBuilder progetti;

    private final Map<String, String> licenze = new ConcurrentHashMap<>();

    @Override
    public void execute() throws MojoExecutionException, MojoFailureException {
        Configurazione config;
        try {
            config = Configurazione.risolvi(new Configurazione.Grezza(soglia, urlNodo, indirizzoRegistro,
                    falliSeRegistroIrraggiungibile, percorsoGrype, urlIpfs, timeoutSecondi, fileChiaveRegistrante,
                    fileChiaveSegnalatore), System.getenv(), project.getBasedir().toPath());
        } catch (BeGrapeException e) {
            throw new MojoExecutionException(e.getMessage(), e);
        }
        byte[] bom;
        DocumentoSbom sbom;
        try {
            sbom = GeneratoreSbom.daGrafo(grafoRisolto(), this::licenza);
            bom = ScrittoreSbom.scrivi(sbom);
            Path file = Path.of(project.getBuild().getDirectory(), "begrape", "bom.json");
            Files.createDirectories(file.getParent());
            Files.write(file, bom);
            getLog().info("BeGrape: SBOM CycloneDX 1.7 scritta in " + file);
            // la si rilegge dal file, come farebbe chiunque altro (rf-01_04)
            sbom = new LettoreSbom(getLog()::warn).leggi(Files.readAllBytes(file));
        } catch (IOException e) {
            throw new MojoExecutionException("Impossibile scrivere target/begrape/bom.json: " + e.getMessage()
                    + ". Azione: controllare i permessi della cartella target", e);
        }
        FlussoVerifica.Esito esito;
        try {
            esito = new FlussoVerifica(config, Fabbrica.reale(config), new Uscita() {
                @Override
                public void info(String m) {
                    getLog().info(m);
                }

                @Override
                public void avviso(String m) {
                    getLog().warn(m);
                }
            }).esegui(sbom, bom);
        } catch (FlussoVerifica.Interruzione e) {
            throw new MojoFailureException("BeGrape: " + e.getMessage(), e);
        } catch (BeGrapeException e) {
            throw new MojoExecutionException("BeGrape: " + e.getMessage(), e);
        }
        if (esito.fallita()) {
            throw new MojoFailureException("BeGrape: build fallita, " + esito.riepilogo());
        }
        getLog().info("BeGrape: " + esito.riepilogo());
    }

    private DependencyNode grafoRisolto() throws MojoExecutionException {
        ProjectBuildingRequest richiesta = new DefaultProjectBuildingRequest(session.getProjectBuildingRequest());
        richiesta.setProject(project);
        try {
            // grafo risolto (quello che Maven usa davvero), scope compile + runtime
            return grafo.buildDependencyGraph(richiesta, new ScopeArtifactFilter(Artifact.SCOPE_RUNTIME));
        } catch (DependencyGraphBuilderException e) {
            throw new MojoExecutionException("Impossibile risolvere il grafo delle dipendenze: " + e.getMessage()
                    + ". Azione: eseguire mvn dependency:tree per individuare la dipendenza mancante", e);
        }
    }

    /** Licenza dal POM dell'artefatto (con cache); NOASSERTION se assente o non leggibile. */
    String licenza(Artifact a) {
        if (a == project.getArtifact()) {
            return nomeLicenza(project.getLicenses());
        }
        return licenze.computeIfAbsent(a.getGroupId() + ":" + a.getArtifactId() + ":" + a.getVersion(), k -> {
            try {
                ProjectBuildingRequest r = new DefaultProjectBuildingRequest(session.getProjectBuildingRequest());
                r.setProcessPlugins(false);
                r.setResolveDependencies(false);
                r.setValidationLevel(org.apache.maven.model.building.ModelBuildingRequest.VALIDATION_LEVEL_MINIMAL);
                return nomeLicenza(progetti.build(a, true, r).getProject().getLicenses());
            } catch (ProjectBuildingException | RuntimeException e) {
                return "NOASSERTION";
            }
        });
    }

    static String nomeLicenza(List<License> l) {
        if (l == null || l.isEmpty() || l.get(0).getName() == null || l.get(0).getName().isBlank()) {
            return "NOASSERTION";
        }
        return l.get(0).getName().trim();
    }
}
