package it.team34.begrape.service;

import it.team34.begrape.types.Severity;
import it.team34.begrape.types.Purl;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.InvalidIdentifierException;
import it.team34.begrape.errors.VulnerabilityAlreadyReportedException;
import it.team34.begrape.interfaces.AlertListener;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.Subscription;

import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Servizio di segnalazione, ritiro e sottoscrizione agli alert
 * (rf-08_*, rf-09_*).
 */
public class ReportingService {

    private final RegistryClient registry;

    public ReportingService(RegistryClient registry) {
        this.registry = registry;
    }

    /**
     * Normalizza l'identificativo in maiuscolo, eliminando gli spazi
     * iniziali e finali. Deve contenere da 1 a 32 caratteri ASCII
     * stampabili, senza spazi interni, per essere rappresentabile
     * in un bytes32.
     */
    public static String normalizeId(String id) {
        // Il controllo precede trim() e toUpperCase(): il primo elimina anche
        // i caratteri di controllo, il secondo può convertire in ASCII
        // caratteri che non lo sono (per esempio "ß" in "SS").
        if (id == null || !id.chars().allMatch(ReportingService::isPrintableAscii)) {
            throw new InvalidIdentifierException(String.valueOf(id));
        }

        String trimmed = id.trim();

        if (trimmed.isEmpty()
                || trimmed.length() > 32
                || trimmed.indexOf(' ') >= 0) {

            throw new InvalidIdentifierException(id);
        }

        return trimmed.toUpperCase(Locale.ROOT);
    }

    /** Caratteri ASCII stampabili, spazio compreso. */
    private static boolean isPrintableAscii(int character) {
        return character >= ' ' && character <= '~';
    }

    public void report(String purl, String vulnerabilityId, Severity severity) {
        if (!severity.isReportable()) {
            throw new BeGrapeException(
                    "La gravità " + severity.text() + " non si può segnalare al registro",
                    "usare low, medium, high o critical");
        }

        String canonicalPurl = Purl.canonicalize(purl);
        String id = normalizeId(vulnerabilityId);

        // Evita di spendere gas per una transazione destinata a fallire.
        if (registry.isActivelyReported(canonicalPurl, id)) {
            throw new VulnerabilityAlreadyReportedException(canonicalPurl, id);
        }

        registry.report(canonicalPurl, id, severity);
    }

    public void withdraw(String purl, String vulnerabilityId) {
        registry.withdraw(
                Purl.canonicalize(purl),
                normalizeId(vulnerabilityId));
    }

    public boolean isActivelyReported(String purl, String vulnerabilityId) {
        return registry.isActivelyReported(
                Purl.canonicalize(purl),
                normalizeId(vulnerabilityId));
    }

    /**
     * Sottoscrive il listener agli alert dei soli purl indicati (rf-09_01).
     * Un insieme vuoto viene rifiutato: in un filtro sui log della blockchain
     * equivarrebbe a nessuna restrizione e consegnerebbe tutti gli alert.
     */
    public Subscription subscribe(Set<String> purls, AlertListener listener) {
        if (purls.isEmpty()) {
            throw new BeGrapeException(
                    "Nessun purl indicato per la sottoscrizione agli alert",
                    "indicare almeno un purl");
        }

        Set<String> canonicalPurls = purls.stream()
                .map(Purl::canonicalize)
                .collect(Collectors.toSet());

        return registry.subscribe(canonicalPurls, listener);
    }
}
