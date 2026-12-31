package it.team34.begrape.types;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Contenuto di una SBOM necessario a BeGrape (rf-01_04): progetto, componenti con licenza e archi diretti.
 * Le chiavi sono purl canonici; l'ordine di inserimento è preservato.
 */
public record SbomDocument(Optional<String> project, Map<String, String> licenses, Map<String, List<String>> dependencies) {

    public SbomDocument {
        licenses = Collections.unmodifiableMap(new LinkedHashMap<>(licenses));
        var copy = new LinkedHashMap<String, List<String>>();
        dependencies.forEach((k, v) -> copy.put(k, List.copyOf(v)));
        dependencies = Collections.unmodifiableMap(copy);
    }

    /** Tutti i purl, compreso il progetto se presente. */
    public List<String> purl() {
        return List.copyOf(licenses.keySet());
    }

    public List<String> dependenciesOf(String purl) {
        return dependencies.getOrDefault(purl, List.of());
    }

    public String licenseOf(String purl) {
        return licenses.getOrDefault(purl, "NOASSERTION");
    }
}
