package it.poliba.begrape.plugin;

import it.poliba.begrape.errori.BeGrapeException;

/** Parametro del plugin mancante o non valido: il messaggio nomina il parametro (rf-04_03). */
public class ParametroNonValidoException extends BeGrapeException {
    public ParametroNonValidoException(String parametro, String causa, String azione) {
        super("Parametro " + parametro + ": " + causa, azione);
    }
}
