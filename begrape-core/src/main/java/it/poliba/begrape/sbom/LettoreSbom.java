package it.poliba.begrape.sbom;

import it.poliba.begrape.dominio.DocumentoSbom;
import it.poliba.begrape.dominio.Purl;
import it.poliba.begrape.errori.SbomNonValidaException;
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

/** CycloneDX JSON → {@link DocumentoSbom} (rf-01_04). I componenti senza purl valido si scartano con un avviso. */
public final class LettoreSbom {

    private final Consumer<String> avvisi;

    public LettoreSbom(Consumer<String> avvisi) {
        this.avvisi = avvisi;
    }

    public DocumentoSbom leggi(byte[] json) {
        Bom bom;
        try {
            bom = new JsonParser().parse(json);
        } catch (ParseException e) {
            throw new SbomNonValidaException("La SBOM non è un documento CycloneDX JSON leggibile: " + e.getMessage(), e);
        }
        Map<String, String> purlDiRef = new HashMap<>();
        Map<String, String> licenze = new LinkedHashMap<>();
        Optional<String> progetto = Optional.empty();
        if (bom.getMetadata() != null && bom.getMetadata().getComponent() != null) {
            progetto = aggiungi(bom.getMetadata().getComponent(), purlDiRef, licenze);
        }
        if (bom.getComponents() != null) {
            for (Component c : bom.getComponents()) {
                aggiungi(c, purlDiRef, licenze);
            }
        }
        Map<String, List<String>> archi = new LinkedHashMap<>();
        if (bom.getDependencies() != null) {
            for (Dependency d : bom.getDependencies()) {
                String da = purlDiRef.get(d.getRef());
                if (da == null || d.getDependencies() == null) {
                    continue;
                }
                List<String> verso = new ArrayList<>();
                for (Dependency figlio : d.getDependencies()) {
                    String a = purlDiRef.get(figlio.getRef());
                    if (a != null && !verso.contains(a)) {
                        verso.add(a);
                    }
                }
                archi.put(da, verso);
            }
        }
        return new DocumentoSbom(progetto, licenze, archi);
    }

    private Optional<String> aggiungi(Component c, Map<String, String> purlDiRef, Map<String, String> licenze) {
        if (c.getPurl() == null || !Purl.valido(c.getPurl())) {
            avvisi.accept("Il componente " + c.getName() + " non ha un purl valido ed è escluso dall'analisi del registro."
                    + " Azione: verificare che la SBOM riporti un purl con versione per ogni componente");
            return Optional.empty();
        }
        String purl = Purl.canonico(c.getPurl());
        purlDiRef.put(c.getBomRef() != null ? c.getBomRef() : c.getPurl(), purl);
        licenze.putIfAbsent(purl, licenza(c.getLicenses()));
        return Optional.of(purl);
    }

    private static String licenza(LicenseChoice scelta) {
        if (scelta == null) {
            return "NOASSERTION";
        }
        if (scelta.getExpression() != null) {
            return scelta.getExpression().getValue();
        }
        if (scelta.getLicenses() != null && !scelta.getLicenses().isEmpty()) {
            var l = scelta.getLicenses().get(0);
            return l.getId() != null ? l.getId() : l.getName() != null ? l.getName() : "NOASSERTION";
        }
        return "NOASSERTION";
    }
}
