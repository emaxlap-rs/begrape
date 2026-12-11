package it.team34.begrape.errori;

/** Archivio fuori catena non raggiungibile o in timeout (rnf-06). */
public class ArchivioNonRaggiungibileException extends BeGrapeException {
    public ArchivioNonRaggiungibileException(String url) {
        super("L'archivio fuori catena " + url + " non risponde", "avviare IPFS (Kubo, API su :5001) o correggere l'URL con begrape.urlIpfs / BEGRAPE_URL_IPFS");
    }

    public ArchivioNonRaggiungibileException(String url, Throwable origine) {
        super("L'archivio fuori catena " + url + " non risponde", "avviare IPFS (Kubo, API su :5001) o correggere l'URL con begrape.urlIpfs / BEGRAPE_URL_IPFS", origine);
    }
}
