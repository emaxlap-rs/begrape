package it.team34.begrape.error;

/** Operation on a component that is not registered. */
public class ComponentNotRegisteredException extends BeGrapeException {
    public ComponentNotRegisteredException(String purl) {
        super("Il componente " + purl + " non è registrato nel registro", "registrarlo prima di segnalarne le vulnerabilità o di verificarlo");
    }
}
