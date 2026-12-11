package it.team34.begrape.dominio;

import java.time.Instant;
import java.util.Optional;

/** Segnalazione registrata sul componente stesso, ritirate comprese (rf-10_01). */
public record Segnalazione(String idVulnerabilita, Gravita gravita, String segnalatore, Instant data,
                           boolean ritirata, Optional<Instant> dataRitiro) {
    public boolean attiva() {
        return !ritirata;
    }
}
