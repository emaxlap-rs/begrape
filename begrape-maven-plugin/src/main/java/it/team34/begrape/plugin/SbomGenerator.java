package it.team34.begrape.plugin;

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import it.team34.begrape.types.SbomDocument;
import org.eclipse.aether.artifact.Artifact;
import org.eclipse.aether.graph.DependencyNode;
import org.eclipse.aether.util.graph.transformer.ConflictResolver;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.Function;

/**
 * Dal grafo verbose di Maven Resolver (scope compile e runtime) al {@link SbomDocument}: un componente per artefatto
 * con purl {@code pkg:maven/g/a@v?type=…}, licenza dal POM e archi diretti conservati anche sui nodi omessi per
 * duplicato o conflitto (rf-01_01, rf-01_04).
 */
public final class SbomGenerator {

    private SbomGenerator() {
    }

    public static SbomDocument fromGraph(DependencyNode root, Function<Artifact, String> license) {
        Map<String, String> licenses = new LinkedHashMap<>();
        Map<String, List<String>> edges = new LinkedHashMap<>();
        String project = purl(root.getArtifact());
        licenses.put(project, license.apply(root.getArtifact()));
        visit(root, license, licenses, edges);
        return new SbomDocument(Optional.of(project), licenses, edges);
    }

    private static void visit(DependencyNode node, Function<Artifact, String> license,
                              Map<String, String> licenses, Map<String, List<String>> edges) {
        String from = purl(node.getArtifact());
        List<String> children = edges.computeIfAbsent(from, k -> new ArrayList<>());
        for (DependencyNode child : node.getChildren()) {
            DependencyNode target = winner(child);
            if (!isRuntime(target)) {
                continue;
            }
            String to = purl(target.getArtifact());
            if (!from.equals(to) && !children.contains(to)) {
                children.add(to);
            }
            if (!licenses.containsKey(to)) {
                licenses.put(to, license.apply(target.getArtifact()));
                visit(target, license, licenses, edges);
            }
        }
    }

    private static DependencyNode winner(DependencyNode node) {
        Map<?, ?> data = node.getData();
        Object winner = data == null ? null : data.get(ConflictResolver.NODE_DATA_WINNER);
        return winner instanceof DependencyNode w ? w : node;
    }

    private static boolean isRuntime(DependencyNode node) {
        if (node.getDependency() == null) {
            return true;
        }
        String scope = node.getDependency().getScope();
        return scope == null || scope.isEmpty() || "compile".equals(scope) || "runtime".equals(scope);
    }

    static String artifactType(Artifact artifact) {
        String type = artifact.getProperty("type", artifact.getExtension());
        return (type == null || type.isEmpty()) ? "jar" : type;
    }

    /** purl canonico dell'artefatto; il tipo (e l'eventuale classifier) va nei qualificatori. */
    public static String purl(Artifact artifact) {
        TreeMap<String, String> qualifiers = new TreeMap<>();
        qualifiers.put("type", artifactType(artifact));
        if (artifact.getClassifier() != null && !artifact.getClassifier().isEmpty()) {
            qualifiers.put("classifier", artifact.getClassifier());
        }
        try {
            return new PackageURL("maven", artifact.getGroupId(), artifact.getArtifactId(),
                    artifact.getBaseVersion(), qualifiers, null).canonicalize();
        } catch (MalformedPackageURLException e) {
            throw new IllegalStateException("Coordinate Maven non valide: " + artifact, e);
        }
    }
}
