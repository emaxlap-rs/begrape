package it.team34.begrape.plugin;

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import it.team34.begrape.dominio.DocumentoSbom;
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
 * Dal grafo risolto di Maven (scope compile e runtime) al {@link DocumentoSbom}: un componente per artefatto con
 * purl {@code pkg:maven/g/a@v?type=…}, licenza dal POM, archi diretti (rf-01_01, rf-01_04).
 */
public final class GeneratoreSbom {

    private GeneratoreSbom() {
    }

    public static DocumentoSbom daGrafo(DependencyNode radice, Function<Artifact, String> licenza) {
        Map<String, String> licenze = new LinkedHashMap<>();
        Map<String, List<String>> archi = new LinkedHashMap<>();
        String progetto = purl(radice.getArtifact());
        licenze.put(progetto, licenza.apply(radice.getArtifact()));
        visita(radice, licenza, licenze, archi);
        return new DocumentoSbom(Optional.of(progetto), licenze, archi);
    }

    private static void visita(DependencyNode nodo, Function<Artifact, String> licenza,
                               Map<String, String> licenze, Map<String, List<String>> archi) {
        String da = purl(nodo.getArtifact());
        List<String> figli = archi.computeIfAbsent(da, k -> new ArrayList<>());
        for (DependencyNode figlio : nodo.getChildren()) {
            String a = purl(figlio.getArtifact());
            if (!figli.contains(a)) {
                figli.add(a);
            }
            if (!licenze.containsKey(a)) {
                licenze.put(a, licenza.apply(figlio.getArtifact()));
                visita(figlio, licenza, licenze, archi);
            }
        }
    }

    /** purl canonico dell'artefatto; il tipo (e l'eventuale classifier) va nei qualificatori. */
    public static String purl(Artifact a) {
        TreeMap<String, String> qualificatori = new TreeMap<>();
        qualificatori.put("type", a.getType() == null ? "jar" : a.getType());
        if (a.getClassifier() != null && !a.getClassifier().isEmpty()) {
            qualificatori.put("classifier", a.getClassifier());
        }
        try {
            return new PackageURL("maven", a.getGroupId(), a.getArtifactId(), a.getBaseVersion(), qualificatori, null).canonicalize();
        } catch (MalformedPackageURLException e) {
            throw new IllegalStateException("Coordinate Maven non valide: " + a, e);
        }
    }
}
