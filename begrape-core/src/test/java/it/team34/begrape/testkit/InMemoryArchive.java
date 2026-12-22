package it.team34.begrape.testkit;

import it.team34.begrape.errors.ArchiveUnreachableException;
import it.team34.begrape.interfaces.SbomArchive;
import it.team34.begrape.sbom.Sha256;

import java.util.HashMap;
import java.util.Map;

/** Archivio in memoria; {@link #tamper(String)} cambia un byte della copia archiviata. */
public class InMemoryArchive implements SbomArchive {

    private final Map<String, byte[]> files = new HashMap<>();
    private boolean available = true;

    @Override
    public String store(byte[] sbom) {
        if (!available) {
            throw new ArchiveUnreachableException("memory://");
        }
        String ref = "memory://" + Sha256.sha256(sbom);
        files.put(ref, sbom.clone());
        return ref;
    }

    @Override
    public byte[] retrieve(String sbomRef) {
        byte[] b = files.get(sbomRef);
        if (!available || b == null) {
            throw new ArchiveUnreachableException(sbomRef);
        }
        return b.clone();
    }

    public void tamper(String sbomRef) {
        files.get(sbomRef)[0] ^= 1;
    }

    public void makeUnreachable() {
        available = false;
    }

    public int fileCount() {
        return files.size();
    }
}
