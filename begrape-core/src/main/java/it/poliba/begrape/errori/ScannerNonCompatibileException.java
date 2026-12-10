package it.poliba.begrape.errori;

/** Grype assente dal requisito di versione minima o analisi fallita (rnf-32). */
public class ScannerNonCompatibileException extends BeGrapeException {
    public ScannerNonCompatibileException(String causa) {
        super(causa, "installare Grype ≥ 0.115.0 (yay -S grype-bin oppure https://get.anchore.io/grype) ed eseguire grype db update");
    }
}
