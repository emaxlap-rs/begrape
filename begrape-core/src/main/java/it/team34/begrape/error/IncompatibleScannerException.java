package it.team34.begrape.error;

/** Grype below the minimum required version or failed analysis (rnf-32). */
public class IncompatibleScannerException extends BeGrapeException {
    public IncompatibleScannerException(String reason) {
        super(reason, "installare Grype ≥ 0.115.0 (yay -S grype-bin oppure https://get.anchore.io/grype) ed eseguire grype db update");
    }
}
