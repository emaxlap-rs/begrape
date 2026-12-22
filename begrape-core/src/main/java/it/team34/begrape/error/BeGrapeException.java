package it.team34.begrape.error;

/**
 * BeGrape error: every message carries the reason and the corrective action (rnf-16).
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
