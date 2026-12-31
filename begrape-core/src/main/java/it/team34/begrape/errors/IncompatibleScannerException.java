package it.team34.begrape.errors;

/** Grype sotto la versione minima richiesta o analisi fallita (rnf-32). */
public class IncompatibleScannerException extends BeGrapeException {
    public IncompatibleScannerException(String reason) {
        super(reason, "installare Grype ≥ 0.115.0 (yay -S grype-bin oppure https://get.anchore.io/grype) ed eseguire grype db update");
    }
}
