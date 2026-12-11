package it.team34.begrape.dominio;

import java.util.List;
import java.util.Optional;

/**
 * Stato di sicurezza di un componente (rf-02_01, rf-10_01). {@code voci} contiene ogni segnalazione del componente e
 * della chiusura delle sue dipendenze, ritirate comprese, con il componente d'origine e il percorso più corto.
 */
public record StatoSicurezza(String purl, Stato stato, Optional<Gravita> gravitaEfficace, List<Voce> voci) {

    public enum Stato { NON_REGISTRATO, INTEGRO, COLPITO, VULNERABILE }

    /** Una segnalazione vista dal componente interrogato: percorso da lui fino all'origine compresa. */
    public record Voce(Segnalazione segnalazione, String origine, List<String> percorso) {
        public Voce {
            percorso = List.copyOf(percorso);
        }
    }

    public StatoSicurezza {
        voci = List.copyOf(voci);
    }

    public static StatoSicurezza nonRegistrato(String purl) {
        return new StatoSicurezza(purl, Stato.NON_REGISTRATO, Optional.empty(), List.of());
    }

    public boolean registrato() {
        return stato != Stato.NON_REGISTRATO;
    }
}
