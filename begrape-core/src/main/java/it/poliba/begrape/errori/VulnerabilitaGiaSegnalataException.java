package it.poliba.begrape.errori;

/** Segnalazione già attiva (rf-08_07). */
public class VulnerabilitaGiaSegnalataException extends BeGrapeException {
    public VulnerabilitaGiaSegnalataException(String purl, String idVulnerabilita) {
        super("La vulnerabilità " + idVulnerabilita + " è già segnalata e attiva sul componente " + purl, "nessuna; per cambiarne la gravità ritirarla e segnalarla di nuovo");
    }
}
