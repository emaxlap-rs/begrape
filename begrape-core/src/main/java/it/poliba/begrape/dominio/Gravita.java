package it.poliba.begrape.dominio;

import java.util.Locale;

/**
 * Gravità di una vulnerabilità. L'ordine dei valori coincide con l'enum {@code Severity} del contratto.
 * NEGLIGIBLE e UNKNOWN compaiono nel report ma non superano mai una soglia e non si segnalano (§6.8).
 */
public enum Gravita {
    UNKNOWN, NEGLIGIBLE, LOW, MEDIUM, HIGH, CRITICAL;

    /** Converte la gravità di Grype o del registro; valori sconosciuti diventano UNKNOWN. */
    public static Gravita da(String testo) {
        if (testo == null) {
            return UNKNOWN;
        }
        try {
            return valueOf(testo.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return UNKNOWN;
        }
    }

    /** Il contratto e la soglia accettano solo low–critical. */
    public boolean segnalabile() {
        return compareTo(LOW) >= 0;
    }

    /** true se questa gravità raggiunge la soglia (che è sempre low–critical). */
    public boolean almeno(Gravita soglia) {
        return segnalabile() && compareTo(soglia) >= 0;
    }

    public String testo() {
        return name().toLowerCase(Locale.ROOT);
    }
}
