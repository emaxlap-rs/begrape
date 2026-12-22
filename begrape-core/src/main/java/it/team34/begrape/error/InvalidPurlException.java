package it.team34.begrape.error;

/** Non-compliant identifier (rnf-13). */
public class InvalidPurlException extends BeGrapeException {
    public InvalidPurlException(String purl) {
        super("Il purl \"" + purl + "\" non è conforme alla specifica purl", "usare un identificativo nella forma pkg:tipo/namespace/nome@versione");
    }
}
