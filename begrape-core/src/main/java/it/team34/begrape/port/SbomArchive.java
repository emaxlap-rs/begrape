package it.team34.begrape.port;

/** Off-chain archive of SBOMs (rf-06_05). */
public interface SbomArchive {

    /** Stores the bytes and returns the reference (e.g. ipfs://CID). */
    String store(byte[] sbom);

    /** Retrieves the bytes from the reference; ArchiveUnreachableException if it fails within the timeout. */
    byte[] retrieve(String sbomRef);
}
