package it.team34.begrape.testkit;

import it.team34.begrape.errori.ArchivioNonRaggiungibileException;
import it.team34.begrape.porte.ArchivioSbom;
import it.team34.begrape.sbom.Impronta;

import java.util.HashMap;
import java.util.Map;

/** Archivio in memoria; {@link #altera(String)} cambia un byte della copia archiviata. */
public class ArchivioInMemoria implements ArchivioSbom {

    private final Map<String, byte[]> file = new HashMap<>();
    private boolean disponibile = true;

    @Override
    public String archivia(byte[] sbom) {
        if (!disponibile) {
            throw new ArchivioNonRaggiungibileException("memoria://");
        }
        String rif = "memoria://" + Impronta.sha256(sbom);
        file.put(rif, sbom.clone());
        return rif;
    }

    @Override
    public byte[] recupera(String riferimento) {
        byte[] b = file.get(riferimento);
        if (!disponibile || b == null) {
            throw new ArchivioNonRaggiungibileException(riferimento);
        }
        return b.clone();
    }

    public void altera(String riferimento) {
        file.get(riferimento)[0] ^= 1;
    }

    public void rendiIrraggiungibile() {
        disponibile = false;
    }

    public int numeroFile() {
        return file.size();
    }
}
