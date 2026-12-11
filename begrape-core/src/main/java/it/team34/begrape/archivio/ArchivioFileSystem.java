package it.team34.begrape.archivio;

import it.team34.begrape.errori.ArchivioNonRaggiungibileException;
import it.team34.begrape.errori.BeGrapeException;
import it.team34.begrape.porte.ArchivioSbom;
import it.team34.begrape.sbom.Impronta;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Archivio su cartella locale, per test e per chi non ha IPFS. Riferimento: file://… */
public class ArchivioFileSystem implements ArchivioSbom {

    private final Path cartella;

    public ArchivioFileSystem(Path cartella) {
        this.cartella = cartella.toAbsolutePath();
    }

    @Override
    public String archivia(byte[] sbom) {
        try {
            Files.createDirectories(cartella);
            Path file = cartella.resolve(Impronta.sha256(sbom) + ".json");
            Files.write(file, sbom);
            return file.toUri().toString();
        } catch (IOException e) {
            throw new ArchivioNonRaggiungibileException(cartella.toString(), e);
        }
    }

    @Override
    public byte[] recupera(String riferimento) {
        if (!riferimento.startsWith("file:")) {
            throw new BeGrapeException("Il riferimento " + riferimento + " non è un file locale",
                    "usare un archivio adatto al riferimento (ipfs:// per IPFS, file:// per il file system)");
        }
        try {
            return Files.readAllBytes(Path.of(java.net.URI.create(riferimento)));
        } catch (IOException | IllegalArgumentException e) {
            throw new ArchivioNonRaggiungibileException(riferimento, e);
        }
    }
}
