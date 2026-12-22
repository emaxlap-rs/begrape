package it.team34.begrape.domain;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Content of an SBOM needed by BeGrape (rf-01_04): project, components with license and direct edges.
 * Keys are canonical purls; insertion order is preserved.
 */
public record SbomDocument(Optional<String> project, Map<String, String> licenses, Map<String, List<String>> dependencies) {

    public SbomDocument {
        licenses = Collections.unmodifiableMap(new LinkedHashMap<>(licenses));
        var copy = new LinkedHashMap<String, List<String>>();
        dependencies.forEach((k, v) -> copy.put(k, List.copyOf(v)));
        dependencies = Collections.unmodifiableMap(copy);
    }

    /** All purls, including the project if present. */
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
