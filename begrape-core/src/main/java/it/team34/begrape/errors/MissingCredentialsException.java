package it.team34.begrape.errors;

/** Scrittura tentata in modalità di sola lettura (rf-04_05). */
public class MissingCredentialsException extends BeGrapeException {
    public MissingCredentialsException(String operation) {
        super("L'operazione " + operation + " richiede una transazione firmata ma non sono state fornite credenziali", "fornire la chiave dell'account con la variabile d'ambiente o con un file fuori dal progetto (rnf-10)");
    }
}
