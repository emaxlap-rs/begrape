package it.team34.begrape.error;

/** Off-chain archive unreachable or timed out (rnf-06). */
public class ArchiveUnreachableException extends BeGrapeException {
    public ArchiveUnreachableException(String url) {
        this(url, null);
    }

    public ArchiveUnreachableException(String url, Throwable cause) {
        super("L'archivio fuori catena " + url + " non risponde", "avviare IPFS (Kubo, API su :5001) o correggere l'URL con begrape.ipfsUrl / BEGRAPE_IPFS_URL", cause);
    }
}
