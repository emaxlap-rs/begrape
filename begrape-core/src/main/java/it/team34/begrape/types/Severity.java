package it.team34.begrape.types;

import java.util.Locale;

/**
 * Gravità di una vulnerabilità. L'ordine dei valori corrisponde all'enum {@code Severity} del contratto.
 * NEGLIGIBLE e UNKNOWN compaiono nel report ma non superano mai una soglia e non vengono segnalate (§6.8).
 */
public enum Severity {
    UNKNOWN, NEGLIGIBLE, LOW, MEDIUM, HIGH, CRITICAL;

    /** Converte la gravità da Grype o dal registro; i valori non riconosciuti diventano UNKNOWN. */
    public static Severity from(String text) {
        if (text == null) {
            return UNKNOWN;
        }
        try {
            return valueOf(text.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            return UNKNOWN;
        }
    }

    /** Il contratto e la soglia accettano solo low–critical. */
    public boolean isReportable() {
        return compareTo(LOW) >= 0;
    }

    /** true se questa gravità raggiunge la soglia (che è sempre low–critical). */
    public boolean isAtLeast(Severity threshold) {
        return isReportable() && compareTo(threshold) >= 0;
    }

    public String text() {
        return name().toLowerCase(Locale.ROOT);
    }
}
