package it.team34.begrape.interfaces;

/** Archivio fuori catena delle SBOM (rf-06_05). */
public interface SbomArchive {

    /** Salva i byte e restituisce il riferimento (ad es. ipfs://CID). */
    String store(byte[] sbom);

    /** Recupera i byte dal riferimento; ArchiveUnreachableException se non riesce entro il timeout. */
    byte[] retrieve(String sbomRef);
}
