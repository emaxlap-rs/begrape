package it.poliba.begrape.errori;

/** Identificatore non conforme (rnf-13). */
public class PurlNonValidoException extends BeGrapeException {
    public PurlNonValidoException(String purl) {
        super("Il purl \"" + purl + "\" non è conforme alla specifica purl", "usare un identificativo nella forma pkg:tipo/namespace/nome@versione");
    }
}
