package it.team34.begrape.errori;

/** Operazione su un componente non registrato. */
public class ComponenteNonRegistratoException extends BeGrapeException {
    public ComponenteNonRegistratoException(String purl) {
        super("Il componente " + purl + " non è registrato nel registro", "registrarlo prima di segnalarne le vulnerabilità o di verificarlo");
    }
}
