package it.team34.begrape.errori;

/** Il registro rifiuta un purl già presente (rf-06_02). */
public class ComponenteGiaRegistratoException extends BeGrapeException {
    public ComponenteGiaRegistratoException(String purl) {
        super("Il componente " + purl + " è già registrato nel registro", "non serve registrarlo di nuovo; per aggiungere dipendenze usare registraSbom, che riusa i componenti presenti");
    }
}
