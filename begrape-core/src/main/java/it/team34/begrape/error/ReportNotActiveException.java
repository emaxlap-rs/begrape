package it.team34.begrape.error;

/** Withdrawal of a report that is absent or already withdrawn (rf-08_10). */
public class ReportNotActiveException extends BeGrapeException {
    public ReportNotActiveException(String purl, String vulnerabilityId) {
        super("La vulnerabilità " + vulnerabilityId + " non ha una segnalazione attiva sul componente " + purl, "controllare identificativo e purl con securityStatus; una segnalazione si ritira una sola volta");
    }
}
