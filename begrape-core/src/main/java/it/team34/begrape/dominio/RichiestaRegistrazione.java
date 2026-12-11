package it.team34.begrape.dominio;

import java.util.List;
import java.util.Optional;

/** Dati per registrare un componente; hash SHA-256 in esadecimale, assente per le dipendenze (rf-06_11). */
public record RichiestaRegistrazione(String purl, String licenza, Optional<String> hashSbom,
                                     Optional<String> riferimentoSbom, List<String> dipendenze) {
    public RichiestaRegistrazione {
        dipendenze = List.copyOf(dipendenze);
    }

    public static RichiestaRegistrazione dipendenza(String purl, String licenza, List<String> dipendenze) {
        return new RichiestaRegistrazione(purl, licenza, Optional.empty(), Optional.empty(), dipendenze);
    }
}
