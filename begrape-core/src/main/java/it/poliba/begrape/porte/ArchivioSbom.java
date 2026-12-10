package it.poliba.begrape.porte;

/** Archivio fuori catena delle SBOM (rf-06_05). */
public interface ArchivioSbom {

    /** Archivia i byte e restituisce il riferimento (es. ipfs://CID). */
    String archivia(byte[] sbom);

    /** Recupera i byte dal riferimento; ArchivioNonRaggiungibileException se non riesce entro il timeout. */
    byte[] recupera(String riferimento);
}
