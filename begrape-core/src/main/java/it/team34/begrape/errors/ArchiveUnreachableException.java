package it.team34.begrape.errors;

/** Archivio fuori catena non raggiungibile o in timeout (rnf-06). */
public class ArchiveUnreachableException extends BeGrapeException {
    public ArchiveUnreachableException(String url) {
        this(url, null);
    }

    public ArchiveUnreachableException(String url, Throwable cause) {
        super("L'archivio fuori catena " + url + " non risponde", "avviare IPFS (Kubo, API su :5001) o correggere l'URL con begrape.ipfsUrl / BEGRAPE_IPFS_URL", cause);
    }

    /** Per gli archivi diversi da IPFS, che indicano causa e azione correttiva proprie. */
    public ArchiveUnreachableException(String reason, String correctiveAction, Throwable cause) {
        super(reason, correctiveAction, cause);
    }
}
