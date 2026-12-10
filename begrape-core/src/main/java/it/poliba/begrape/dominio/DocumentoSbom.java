package it.poliba.begrape.dominio;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Contenuto di una SBOM che serve a BeGrape (rf-01_04): progetto, componenti con licenza e archi diretti.
 * Le chiavi sono purl canonici; l'ordine di inserimento è conservato.
 */
public record DocumentoSbom(Optional<String> progetto, Map<String, String> licenze, Map<String, List<String>> dipendenze) {

    public DocumentoSbom {
        licenze = java.util.Collections.unmodifiableMap(new LinkedHashMap<>(licenze));
        var copia = new LinkedHashMap<String, List<String>>();
        dipendenze.forEach((k, v) -> copia.put(k, List.copyOf(v)));
        dipendenze = java.util.Collections.unmodifiableMap(copia);
    }

    /** Tutti i purl, progetto compreso se presente. */
    public List<String> purl() {
        return List.copyOf(licenze.keySet());
    }

    public List<String> dipendenzeDi(String purl) {
        return dipendenze.getOrDefault(purl, List.of());
    }

    public String licenzaDi(String purl) {
        return licenze.getOrDefault(purl, "NOASSERTION");
    }
}
