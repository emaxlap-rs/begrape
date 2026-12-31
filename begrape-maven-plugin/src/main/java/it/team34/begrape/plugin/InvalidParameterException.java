package it.team34.begrape.plugin;

import it.team34.begrape.errors.BeGrapeException;

/** Parametro del plugin mancante o non valido: il messaggio nomina il parametro (rf-04_03). */
public class InvalidParameterException extends BeGrapeException {
    public InvalidParameterException(String parameter, String reason, String correctiveAction) {
        super("Parametro " + parameter + ": " + reason, correctiveAction);
    }
}
