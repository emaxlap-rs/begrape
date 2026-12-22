package it.team34.begrape.error;

/** Write attempted in read-only mode (rf-04_05). */
public class MissingCredentialsException extends BeGrapeException {
    public MissingCredentialsException(String operation) {
        super("L'operazione " + operation + " richiede una transazione firmata ma non sono state fornite credenziali", "fornire la chiave dell'account con la variabile d'ambiente o con un file fuori dal progetto (rnf-10)");
    }
}
