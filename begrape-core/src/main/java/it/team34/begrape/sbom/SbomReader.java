package it.team34.begrape.sbom;

import it.team34.begrape.domain.SbomDocument;
import it.team34.begrape.domain.Purl;
import it.team34.begrape.error.InvalidSbomException;
import org.cyclonedx.exception.ParseException;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.LicenseChoice;
import org.cyclonedx.parsers.JsonParser;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * Conversione da CycloneDX JSON a {@link SbomDocument} (rf-01_04).
 * I componenti privi di un PURL valido vengono esclusi con un avviso.
 */
public final class SbomReader {

    private final Consumer<String> warnings;

    public SbomReader(Consumer<String> warnings) {
        this.warnings = warnings;
    }

    public SbomDocument read(byte[] json) {
        Bom bom;

        try {
            bom = new JsonParser().parse(json);
        } catch (ParseException e) {
            throw new InvalidSbomException(
                    "La SBOM non è un documento CycloneDX JSON leggibile: "
                            + e.getMessage(), e);
        }

        Map<String, String> purlByRef = new HashMap<>();
        Map<String, String> licenses = new LinkedHashMap<>();
        Optional<String> project = Optional.empty();

        if (bom.getMetadata() != null
                && bom.getMetadata().getComponent() != null) {
            project = addComponent(
                    bom.getMetadata().getComponent(),
                    purlByRef,
                    licenses);
        }

        if (bom.getComponents() != null) {
            for (Component c : bom.getComponents()) {
                addComponent(c, purlByRef, licenses);
            }
        }

        Map<String, List<String>> edges = new LinkedHashMap<>();

        if (bom.getDependencies() != null) {
            for (Dependency d : bom.getDependencies()) {
                String from = purlByRef.get(d.getRef());

                if (from == null || d.getDependencies() == null) {
                    continue;
                }

                List<String> targets = new ArrayList<>();

                for (Dependency child : d.getDependencies()) {
                    String to = purlByRef.get(child.getRef());

                    if (to != null && !targets.contains(to)) {
                        targets.add(to);
                    }
                }

                edges.put(from, targets);
            }
        }

        return new SbomDocument(project, licenses, edges);
    }

    private Optional<String> addComponent(
            Component c,
            Map<String, String> purlByRef,
            Map<String, String> licenses) {

        if (c.getPurl() == null || !Purl.isValid(c.getPurl())) {
            warnings.accept(
                    "Il componente " + c.getName()
                            + " non ha un purl valido ed è escluso dall'analisi del registro."
                            + " Azione: verificare che la SBOM riporti un purl con versione per ogni componente");

            return Optional.empty();
        }

        String purl = Purl.canonicalize(c.getPurl());

        purlByRef.put(
                c.getBomRef() != null ? c.getBomRef() : c.getPurl(),
                purl);

        licenses.putIfAbsent(purl, readLicense(c.getLicenses()));

        return Optional.of(purl);
    }

    private static String readLicense(LicenseChoice choice) {
        if (choice == null || choice.getItems() == null) {
            return "NOASSERTION";
        }

        List<String> licenses = new ArrayList<>();

        // Raccoglie tutte le licenze e le espressioni disponibili.
        for (var item : choice.getItems()) {
            if (item.getExpression() != null) {
                String expression = item.getExpression().getValue();

                if (expression != null && !expression.isBlank()) {
                    licenses.add(expression);
                }
            }

            var license = item.getLicense();

            if (license != null) {
                if (license.getId() != null && !license.getId().isBlank()) {
                    licenses.add(license.getId());
                } else if (license.getName() != null && !license.getName().isBlank()) {
                    licenses.add(license.getName());
                }
            }
        }

        return licenses.isEmpty()
                ? "NOASSERTION"
                : String.join("; ", licenses);
    }
}
