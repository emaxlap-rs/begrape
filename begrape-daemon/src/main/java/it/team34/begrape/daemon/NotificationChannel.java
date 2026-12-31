package it.team34.begrape.daemon;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import it.team34.begrape.types.Alert;

import java.util.LinkedHashMap;
import java.util.Map;

/** Destinazione degli alert (rf-09_03). */
public interface NotificationChannel {

    /** Consegna l'alert; se non ci riesce lancia BeGrapeException. */
    void send(Alert alert);

    /** Campi del JSON: colpito, origine, id, gravità, blocco, transazione. */
    static Map<String, Object> fields(Alert alert) {
        Map<String, Object> fields = new LinkedHashMap<>();
        fields.put("affected", alert.affected());
        fields.put("origin", alert.origin());
        fields.put("vulnerabilityId", alert.vulnerabilityId());
        fields.put("severity", alert.severity().text());
        fields.put("block", alert.block());
        fields.put("transaction", alert.transactionHash());
        return fields;
    }

    static String json(Map<String, Object> fields) {
        try {
            return new ObjectMapper().writeValueAsString(fields);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }
}
