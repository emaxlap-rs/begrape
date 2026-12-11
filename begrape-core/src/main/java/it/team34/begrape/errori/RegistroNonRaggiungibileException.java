package it.team34.begrape.errori;

/** Nodo EVM non raggiungibile (rf-04_04, rnf-06). */
public class RegistroNonRaggiungibileException extends BeGrapeException {
    public RegistroNonRaggiungibileException(String url) {
        super("Il nodo del registro " + url + " non risponde", "avviare il nodo (anvil) o correggere l'URL con begrape.urlNodo / BEGRAPE_URL_NODO");
    }

    public RegistroNonRaggiungibileException(String url, Throwable origine) {
        super("Il nodo del registro " + url + " non risponde", "avviare il nodo (anvil) o correggere l'URL con begrape.urlNodo / BEGRAPE_URL_NODO", origine);
    }
}
