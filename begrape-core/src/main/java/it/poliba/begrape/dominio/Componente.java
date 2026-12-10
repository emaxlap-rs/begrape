package it.poliba.begrape.dominio;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Componente come registrato (rf-06_01, rf-07_01). Hash in esadecimale minuscolo senza 0x.
 */
public record Componente(String purl, String licenza, String registrante, Instant dataRegistrazione,
                         Optional<String> hashSbom, Optional<String> riferimentoSbom, List<String> dipendenze) {
    public Componente {
        dipendenze = List.copyOf(dipendenze);
    }
}
