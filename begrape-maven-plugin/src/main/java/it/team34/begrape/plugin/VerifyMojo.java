package it.team34.begrape.plugin;

import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.sbom.SbomReader;
import it.team34.begrape.sbom.SbomWriter;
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
 * {@code begrape:verify}: genera la SBOM CycloneDX 1.7, la confronta con il registro e con Grype e fa fallire la
 * build oltre la soglia (rf-01_01, rf-03_*, rf-04_01). Il lavoro lo fa {@link VerificationFlow}.
 */
@Mojo(name = "verify", defaultPhase = LifecyclePhase.VERIFY, requiresDependencyResolution = ResolutionScope.RUNTIME,
        threadSafe = true)
public class VerifyMojo extends AbstractMojo {

    @Parameter(defaultValue = "${project}", readonly = true, required = true)
    MavenProject project;

    @Parameter(defaultValue = "${session}", readonly = true, required = true)
    MavenSession session;

    @Parameter(property = "begrape.threshold")
    String threshold;
    @Parameter(property = "begrape.nodeUrl")
    String nodeUrl;
    @Parameter(property = "begrape.registryAddress")
    String registryAddress;
    @Parameter(property = "begrape.failIfRegistryUnreachable")
    Boolean failIfRegistryUnreachable;
    @Parameter(property = "begrape.grypePath")
    String grypePath;
    @Parameter(property = "begrape.ipfsUrl")
    String ipfsUrl;
    @Parameter(property = "begrape.timeoutSeconds")
    Integer timeoutSeconds;
    @Parameter(property = "begrape.registrantKeyFile")
    String registrantKeyFile;
    @Parameter(property = "begrape.reporterKeyFile")
    String reporterKeyFile;

    @Component
    DependencyGraphBuilder dependencyGraphBuilder;

    @Component
    ProjectBuilder projectBuilder;

    private final Map<String, String> licenses = new ConcurrentHashMap<>();

    @Override
    public void execute() throws MojoExecutionException, MojoFailureException {
        PluginConfiguration config;
        try {
            config = PluginConfiguration.resolve(new PluginConfiguration.Raw(threshold, nodeUrl, registryAddress,
                    failIfRegistryUnreachable, grypePath, ipfsUrl, timeoutSeconds, registrantKeyFile,
                    reporterKeyFile), System.getenv(), project.getBasedir().toPath());
        } catch (BeGrapeException e) {
            throw new MojoExecutionException(e.getMessage(), e);
        }
        byte[] bom;
        SbomDocument sbom;
        try {
            sbom = SbomGenerator.fromGraph(resolvedGraph(), this::license);
            bom = SbomWriter.write(sbom);
            Path file = Path.of(project.getBuild().getDirectory(), "begrape", "bom.json");
            Files.createDirectories(file.getParent());
            Files.write(file, bom);
            getLog().info("BeGrape: SBOM CycloneDX 1.7 scritta in " + file);
            // la si rilegge dal file, come farebbe chiunque altro (rf-01_04)
            sbom = new SbomReader(getLog()::warn).read(Files.readAllBytes(file));
        } catch (IOException e) {
            throw new MojoExecutionException("Impossibile scrivere target/begrape/bom.json: " + e.getMessage()
                    + ". Azione: controllare i permessi della cartella target", e);
        }
        VerificationFlow.Outcome outcome;
        try {
            outcome = new VerificationFlow(config, AdapterFactory.real(config), new Output() {
                @Override
                public void info(String message) {
                    getLog().info(message);
                }

                @Override
                public void warning(String message) {
                    getLog().warn(message);
                }
            }).run(sbom, bom);
        } catch (VerificationFlow.Interruption e) {
            throw new MojoFailureException("BeGrape: " + e.getMessage(), e);
        } catch (BeGrapeException e) {
            throw new MojoExecutionException("BeGrape: " + e.getMessage(), e);
        }
        if (outcome.failed()) {
            throw new MojoFailureException("BeGrape: build fallita, " + outcome.summary());
        }
        getLog().info("BeGrape: " + outcome.summary());
    }

    private DependencyNode resolvedGraph() throws MojoExecutionException {
        ProjectBuildingRequest request = new DefaultProjectBuildingRequest(session.getProjectBuildingRequest());
        request.setProject(project);
        try {
            // grafo risolto (quello che Maven usa davvero), scope compile + runtime
            return dependencyGraphBuilder.buildDependencyGraph(request, new ScopeArtifactFilter(Artifact.SCOPE_RUNTIME));
        } catch (DependencyGraphBuilderException e) {
            throw new MojoExecutionException("Impossibile risolvere il grafo delle dipendenze: " + e.getMessage()
                    + ". Azione: eseguire mvn dependency:tree per individuare la dipendenza mancante", e);
        }
    }

    /** Licenza dal POM dell'artefatto (con cache); NOASSERTION se assente o non leggibile. */
    String license(Artifact artifact) {
        if (artifact == project.getArtifact()) {
            return licenseName(project.getLicenses());
        }
        return licenses.computeIfAbsent(artifact.getGroupId() + ":" + artifact.getArtifactId() + ":" + artifact.getVersion(), k -> {
            try {
                ProjectBuildingRequest r = new DefaultProjectBuildingRequest(session.getProjectBuildingRequest());
                r.setProcessPlugins(false);
                r.setResolveDependencies(false);
                r.setValidationLevel(org.apache.maven.model.building.ModelBuildingRequest.VALIDATION_LEVEL_MINIMAL);
                return licenseName(projectBuilder.build(artifact, true, r).getProject().getLicenses());
            } catch (ProjectBuildingException | RuntimeException e) {
                return "NOASSERTION";
            }
        });
    }

    static String licenseName(List<License> licenses) {
        if (licenses == null || licenses.isEmpty() || licenses.get(0).getName() == null || licenses.get(0).getName().isBlank()) {
            return "NOASSERTION";
        }
        return licenses.get(0).getName().trim();
    }
}
