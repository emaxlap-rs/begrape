package it.team34.begrape.plugin;

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import it.team34.begrape.types.SbomDocument;
import org.apache.maven.artifact.Artifact;
import org.apache.maven.shared.dependency.graph.DependencyNode;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.Function;

/**
 * Dal grafo risolto di Maven (scope compile e runtime) al {@link SbomDocument}: un componente per artefatto con
 * purl {@code pkg:maven/g/a@v?type=…}, licenza dal POM, archi diretti (rf-01_01, rf-01_04).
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
            String to = purl(child.getArtifact());
            if (!children.contains(to)) {
                children.add(to);
            }
            if (!licenses.containsKey(to)) {
                licenses.put(to, license.apply(child.getArtifact()));
                visit(child, license, licenses, edges);
            }
        }
    }

    /** purl canonico dell'artefatto; il tipo (e l'eventuale classifier) va nei qualificatori. */
    public static String purl(Artifact artifact) {
        TreeMap<String, String> qualifiers = new TreeMap<>();
        qualifiers.put("type", artifact.getType() == null ? "jar" : artifact.getType());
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
