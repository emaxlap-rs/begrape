package it.poliba.begrape.dominio;

/** Ruoli del registro (rf-12_*, rf-13_*). */
public enum Ruolo {
    REGISTRANTE("REGISTRANT_ROLE"),
    SEGNALATORE("REPORTER_ROLE");

    private final String nomeNelContratto;

    Ruolo(String nomeNelContratto) {
        this.nomeNelContratto = nomeNelContratto;
    }

    public String nomeNelContratto() {
        return nomeNelContratto;
    }
}
