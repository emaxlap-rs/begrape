package it.team34.begrape.plugin;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.sbom.SbomReader;
import it.team34.begrape.sbom.SbomWriter;
import it.team34.begrape.types.SbomDocument;
import org.apache.maven.RepositoryUtils;
import org.apache.maven.artifact.Artifact;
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
import org.eclipse.aether.DefaultRepositorySystemSession;
import org.eclipse.aether.RepositorySystem;
import org.eclipse.aether.collection.CollectRequest;
import org.eclipse.aether.collection.DependencyCollectionException;
import org.eclipse.aether.graph.Dependency;
import org.eclipse.aether.graph.DependencyNode;
import org.eclipse.aether.util.graph.transformer.ConflictResolver;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Collectors;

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
    RepositorySystem repositorySystem;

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
            outcome = runFlow(config, sbom, bom);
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

    VerificationFlow.Outcome runFlow(PluginConfiguration config, SbomDocument sbom, byte[] bom) {
        return new VerificationFlow(config, AdapterFactory.real(config), new Output() {
            @Override
            public void info(String message) {
                getLog().info(message);
            }

            @Override
            public void warning(String message) {
                getLog().warn(message);
            }
        }).run(sbom, bom);
    }

    private DependencyNode resolvedGraph() throws MojoExecutionException {
        DefaultRepositorySystemSession repoSession = new DefaultRepositorySystemSession(session.getRepositorySession());
        // mantiene i nodi duplicati con conflict.winner così da non perdere gli archi diretti (rf-01_04)
        repoSession.setConfigProperty(ConflictResolver.CONFIG_PROP_VERBOSE, Boolean.TRUE);
        CollectRequest request = new CollectRequest();
        request.setRootArtifact(RepositoryUtils.toArtifact(project.getArtifact()));
        request.setRepositories(Objects.requireNonNullElse(project.getRemoteProjectRepositories(), List.of()));
        List<Dependency> dependencies = new ArrayList<>();
        for (org.apache.maven.model.Dependency d : project.getDependencies()) {
            dependencies.add(RepositoryUtils.toDependency(d, repoSession.getArtifactTypeRegistry()));
        }
        request.setDependencies(dependencies);
        if (project.getDependencyManagement() != null) {
            List<Dependency> managed = new ArrayList<>();
            for (org.apache.maven.model.Dependency d : project.getDependencyManagement().getDependencies()) {
                managed.add(RepositoryUtils.toDependency(d, repoSession.getArtifactTypeRegistry()));
            }
            request.setManagedDependencies(managed);
        }
        try {
            return repositorySystem.collectDependencies(repoSession, request).getRoot();
        } catch (DependencyCollectionException e) {
            throw new MojoExecutionException("Impossibile risolvere il grafo delle dipendenze: " + e.getMessage()
                    + ". Azione: eseguire mvn dependency:tree per individuare la dipendenza mancante", e);
        }
    }

    /** Licenze dal POM dell'artefatto (con cache); NOASSERTION se assenti o non leggibili. */
    String license(org.eclipse.aether.artifact.Artifact artifact) {
        Artifact projectArtifact = project.getArtifact();
        String type = SbomGenerator.artifactType(artifact);
        if (projectArtifact != null
                && artifact.getGroupId().equals(projectArtifact.getGroupId())
                && artifact.getArtifactId().equals(projectArtifact.getArtifactId())
                && artifact.getBaseVersion().equals(projectArtifact.getBaseVersion())
                && Objects.equals(nullToEmpty(artifact.getClassifier()), nullToEmpty(projectArtifact.getClassifier()))
                && type.equals(projectArtifact.getType() == null || projectArtifact.getType().isEmpty()
                ? "jar" : projectArtifact.getType())) {
            return licenseName(project.getLicenses());
        }
        return licenses.computeIfAbsent(artifact.getGroupId() + ":" + artifact.getArtifactId() + ":"
                + artifact.getBaseVersion(), k -> {
            try {
                ProjectBuildingRequest r = new DefaultProjectBuildingRequest(session.getProjectBuildingRequest());
                r.setProcessPlugins(false);
                r.setResolveDependencies(false);
                r.setValidationLevel(org.apache.maven.model.building.ModelBuildingRequest.VALIDATION_LEVEL_MINIMAL);
                return licenseName(projectBuilder.build(RepositoryUtils.toArtifact(artifact), true, r)
                        .getProject().getLicenses());
            } catch (ProjectBuildingException | RuntimeException e) {
                return "NOASSERTION";
            }
        });
    }

    private static String nullToEmpty(String value) {
        return value == null ? "" : value;
    }

    /** Nomi non vuoti nell'ordine del POM, uniti con il separatore di SbomReader e SbomWriter; altrimenti NOASSERTION. */
    static String licenseName(List<License> licenses) {
        if (licenses == null) {
            return "NOASSERTION";
        }
        String names = licenses.stream()
                .map(License::getName)
                .filter(name -> name != null && !name.isBlank())
                .map(String::strip)
                .collect(Collectors.joining("; "));
        return names.isEmpty() ? "NOASSERTION" : names;
    }
}
