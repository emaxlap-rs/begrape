package it.team34.begrape.types;

import java.util.List;
import java.util.Optional;

/**
 * Stato di sicurezza di un componente (rf-02_01, rf-10_01). {@code entries} contiene ogni segnalazione sul componente e
 * sulla chiusura delle sue dipendenze, ritirate comprese, con il componente di origine e il percorso più breve.
 */
public record SecurityStatus(String purl, Status status, Optional<Severity> effectiveSeverity, List<Entry> entries) {

    public enum Status { NOT_REGISTERED, CLEAN, AFFECTED, VULNERABLE }

    /** Una segnalazione vista dal componente interrogato: percorso da esso fino all'origine compresa. */
    public record Entry(VulnerabilityReport report, String origin, List<String> path) {
        public Entry {
            path = List.copyOf(path);
        }
    }

    public SecurityStatus {
        entries = List.copyOf(entries);
    }

    public static SecurityStatus notRegistered(String purl) {
        return new SecurityStatus(purl, Status.NOT_REGISTERED, Optional.empty(), List.of());
    }

    public boolean isRegistered() {
        return status != Status.NOT_REGISTERED;
    }
}
