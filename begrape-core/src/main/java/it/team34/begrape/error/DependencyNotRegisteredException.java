package it.team34.begrape.error;

/** The registry rejects a dependency that is not registered (rf-06_03). */
public class DependencyNotRegisteredException extends BeGrapeException {
    public DependencyNotRegisteredException(String purl) {
        super("La dipendenza " + purl + " non è registrata nel registro", "registrare prima le dipendenze (la libreria lo fa in ordine topologico con registerSbom)");
    }
}
