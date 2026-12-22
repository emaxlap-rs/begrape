package it.team34.begrape.domain;

import java.util.List;
import java.util.Optional;

/**
 * Security status of a component (rf-02_01, rf-10_01). {@code entries} contains every report on the component and on
 * the closure of its dependencies, including withdrawn ones, with the origin component and the shortest path.
 */
public record SecurityStatus(String purl, Status status, Optional<Severity> effectiveSeverity, List<Entry> entries) {

    public enum Status { NOT_REGISTERED, CLEAN, AFFECTED, VULNERABLE }

    /** A report as seen from the queried component: path from it up to and including the origin. */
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
