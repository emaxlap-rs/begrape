package it.team34.begrape.errors;

/**
 * Errore di BeGrape: ogni messaggio riporta la causa e l'azione correttiva (rnf-16).
 */
public class BeGrapeException extends RuntimeException {

    private final String reason;
    private final String correctiveAction;

    public BeGrapeException(String reason, String correctiveAction) {
        this(reason, correctiveAction, null);
    }

    public BeGrapeException(String reason, String correctiveAction, Throwable cause) {
        super(reason + ". Azione: " + correctiveAction, cause);
        this.reason = reason;
        this.correctiveAction = correctiveAction;
    }

    public String reason() {
        return reason;
    }

    public String correctiveAction() {
        return correctiveAction;
    }
}
