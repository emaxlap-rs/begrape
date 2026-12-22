package it.team34.begrape.errors;

/** Nodo EVM non raggiungibile (rf-04_04, rnf-06). */
public class RegistryUnreachableException extends BeGrapeException {
    public RegistryUnreachableException(String url) {
        this(url, null);
    }

    public RegistryUnreachableException(String url, Throwable cause) {
        super("Il nodo del registro " + url + " non risponde", "avviare il nodo (anvil) o correggere l'URL con begrape.nodeUrl / BEGRAPE_NODE_URL", cause);
    }
}
