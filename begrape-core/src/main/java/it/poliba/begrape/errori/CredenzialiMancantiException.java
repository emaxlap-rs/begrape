package it.poliba.begrape.errori;

/** Scrittura tentata in modalità sola lettura (rf-04_05). */
public class CredenzialiMancantiException extends BeGrapeException {
    public CredenzialiMancantiException(String operazione) {
        super("L'operazione " + operazione + " richiede una transazione firmata ma non sono state fornite credenziali", "fornire la chiave dell'account con la variabile d'ambiente o con un file fuori dal progetto (rnf-10)");
    }
}
