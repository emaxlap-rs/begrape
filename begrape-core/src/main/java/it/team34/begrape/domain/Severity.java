package it.team34.begrape.domain;

import java.util.Locale;

/**
 * Severity of a vulnerability. The order of the values matches the contract's {@code Severity} enum.
 * NEGLIGIBLE and UNKNOWN appear in the report but never exceed a threshold and are not reported (§6.8).
 */
public enum Severity {
    UNKNOWN, NEGLIGIBLE, LOW, MEDIUM, HIGH, CRITICAL;

    /** Converts the severity from Grype or the registry; unrecognized values become UNKNOWN. */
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

    /** The contract and the threshold accept only low–critical. */
    public boolean isReportable() {
        return compareTo(LOW) >= 0;
    }

    /** true if this severity reaches the threshold (which is always low–critical). */
    public boolean isAtLeast(Severity threshold) {
        return isReportable() && compareTo(threshold) >= 0;
    }

    public String text() {
        return name().toLowerCase(Locale.ROOT);
    }
}
