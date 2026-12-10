package it.poliba.begrape.demone;

import com.fasterxml.jackson.databind.ObjectMapper;
import it.poliba.begrape.dominio.Alert;

import java.util.LinkedHashMap;
import java.util.Map;

/** Destinazione degli alert (rf-09_03). */
public interface CanaleNotifica {

    void invia(Alert alert);

    /** Payload JSON: colpito, origine, id, gravità, blocco, transazione. */
    static String json(Alert a) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("colpito", a.colpito());
        m.put("origine", a.origine());
        m.put("idVulnerabilita", a.idVulnerabilita());
        m.put("gravita", a.gravita().testo());
        m.put("blocco", a.blocco());
        m.put("transazione", a.hashTransazione());
        try {
            return new ObjectMapper().writeValueAsString(m);
        } catch (com.fasterxml.jackson.core.JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }
}
