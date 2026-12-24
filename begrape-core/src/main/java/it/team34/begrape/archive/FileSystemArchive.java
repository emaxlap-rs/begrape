package it.team34.begrape.archive;

import it.team34.begrape.errors.ArchiveUnreachableException;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.interfaces.SbomArchive;
import it.team34.begrape.sbom.Sha256;

import java.io.IOException;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;

/** Archivio su cartella locale, per test e per chi non ha IPFS. Riferimento: file://… */
public class FileSystemArchive implements SbomArchive {

    private final Path directory;

    public FileSystemArchive(Path directory) {
        this.directory = directory.toAbsolutePath();
    }

    @Override
    public String store(byte[] sbom) {
        try {
            Files.createDirectories(directory);
            Path file = directory.resolve(Sha256.sha256(sbom) + ".json");
            Files.write(file, sbom);
            return file.toUri().toString();
        } catch (IOException e) {
            throw new ArchiveUnreachableException(directory.toString(), e);
        }
    }

    @Override
    public byte[] retrieve(String sbomRef) {
        if (!sbomRef.startsWith("file:")) {
            throw new BeGrapeException("Il riferimento " + sbomRef + " non è un file locale",
                    "usare un archivio adatto al riferimento (ipfs:// per IPFS, file:// per il file system)");
        }
        try {
            return Files.readAllBytes(Path.of(URI.create(sbomRef)));
        } catch (IOException | IllegalArgumentException e) {
            throw new ArchiveUnreachableException(sbomRef, e);
        }
    }
}
