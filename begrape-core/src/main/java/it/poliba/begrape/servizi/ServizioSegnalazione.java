package it.poliba.begrape.servizi;

import it.poliba.begrape.dominio.Gravita;
import it.poliba.begrape.dominio.Purl;
import it.poliba.begrape.errori.BeGrapeException;
import it.poliba.begrape.errori.IdentificativoNonValidoException;
import it.poliba.begrape.errori.VulnerabilitaGiaSegnalataException;
import it.poliba.begrape.porte.AscoltatoreAlert;
import it.poliba.begrape.porte.ClientRegistro;
import it.poliba.begrape.porte.Sottoscrizione;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/** Segnalazione, ritiro e sottoscrizione agli alert (rf-08_*, rf-09_*). */
public class ServizioSegnalazione {

    private final ClientRegistro registro;

    public ServizioSegnalazione(ClientRegistro registro) {
        this.registro = registro;
    }

    /** Id in maiuscolo, senza spazi, ASCII e al massimo 32 caratteri (il contratto lo tiene in un bytes32). */
    public static String normalizzaId(String id) {
        String n = id == null ? "" : id.trim().toUpperCase(Locale.ROOT);
        if (n.isEmpty() || n.length() > 32 || !StandardCharsets.US_ASCII.newEncoder().canEncode(n)) {
            throw new IdentificativoNonValidoException(String.valueOf(id));
        }
        return n;
    }

    public void segnala(String purl, String idVulnerabilita, Gravita gravita) {
        if (!gravita.segnalabile()) {
            throw new BeGrapeException("La gravità " + gravita.testo() + " non si può segnalare al registro",
                    "usare low, medium, high o critical");
        }
        String p = Purl.canonico(purl);
        String id = normalizzaId(idVulnerabilita);
        if (registro.segnalataAttiva(p, id)) { // evita di spendere gas per un revert certo
            throw new VulnerabilitaGiaSegnalataException(p, id);
        }
        registro.segnala(p, id, gravita);
    }

    public void ritira(String purl, String idVulnerabilita) {
        registro.ritira(Purl.canonico(purl), normalizzaId(idVulnerabilita));
    }

    public boolean segnalataAttiva(String purl, String idVulnerabilita) {
        return registro.segnalataAttiva(Purl.canonico(purl), normalizzaId(idVulnerabilita));
    }

    public Sottoscrizione sottoscrivi(Set<String> purl, AscoltatoreAlert ascoltatore) {
        return registro.sottoscrivi(purl.stream().map(Purl::canonico).collect(Collectors.toSet()), ascoltatore);
    }
}
