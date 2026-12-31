package it.team34.begrape.errors;

/** Il registro rifiuta una dipendenza non registrata (rf-06_03). */
public class DependencyNotRegisteredException extends BeGrapeException {
    public DependencyNotRegisteredException(String purl) {
        super("La dipendenza " + purl + " non è registrata nel registro", "registrare prima le dipendenze (la libreria lo fa in ordine topologico con registerSbom)");
    }
}
