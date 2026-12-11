package it.team34.begrape.plugin;

import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.dominio.OrigineVulnerabilita;

import java.util.List;
import java.util.Optional;

/** Una vulnerabilità del report (rf-02_06): per il registro anche componente d'origine e percorso. */
public record RigaReport(String componente, String id, Gravita gravita, OrigineVulnerabilita origine,
                         Optional<String> componenteOrigine, List<String> percorso, boolean ritirata) {

    public boolean superaSoglia(Gravita soglia) {
        return !ritirata && gravita.almeno(soglia);
    }

    public String testo() {
        var sb = new StringBuilder();
        sb.append(String.format("[%-10s] %s %s origine=%s", gravita.testo(), id, componente,
                origine.name().toLowerCase(java.util.Locale.ROOT)));
        componenteOrigine.ifPresent(o -> sb.append(" da ").append(o));
        if (percorso.size() > 1) {
            sb.append(" percorso: ").append(String.join(" → ", percorso));
        }
        if (ritirata) {
            sb.append(" (ritirata, non conta per la soglia)");
        }
        return sb.toString();
    }
}
