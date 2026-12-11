package it.team34.begrape.errori;

/**
 * Errore di BeGrape: ogni messaggio riporta la causa e l'azione correttiva (rnf-16).
 */
public class BeGrapeException extends RuntimeException {

    private final String causa;
    private final String azioneCorrettiva;

    public BeGrapeException(String causa, String azioneCorrettiva) {
        this(causa, azioneCorrettiva, null);
    }

    public BeGrapeException(String causa, String azioneCorrettiva, Throwable origine) {
        super(causa + ". Azione: " + azioneCorrettiva, origine);
        this.causa = causa;
        this.azioneCorrettiva = azioneCorrettiva;
    }

    public String causa() {
        return causa;
    }

    public String azioneCorrettiva() {
        return azioneCorrettiva;
    }
}
