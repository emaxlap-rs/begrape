package it.team34.begrape.errors;

/** Il registro rifiuta un purl già presente (rf-06_02). */
public class ComponentAlreadyRegisteredException extends BeGrapeException {
    public ComponentAlreadyRegisteredException(String purl) {
        super("Il componente " + purl + " è già registrato nel registro", "non serve registrarlo di nuovo; per aggiungere dipendenze usare registerSbom, che riusa i componenti presenti");
    }
}
