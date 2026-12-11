package it.team34.begrape.errori;

/** Ritiro di una segnalazione assente o già ritirata (rf-08_10). */
public class SegnalazioneNonAttivaException extends BeGrapeException {
    public SegnalazioneNonAttivaException(String purl, String idVulnerabilita) {
        super("La vulnerabilità " + idVulnerabilita + " non ha una segnalazione attiva sul componente " + purl, "controllare identificativo e purl con statoSicurezza; una segnalazione si ritira una sola volta");
    }
}
