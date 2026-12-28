package it.team34.begrape.archive;

import it.team34.begrape.errors.ArchiveUnreachableException;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.interfaces.SbomArchive;
import it.team34.begrape.sbom.Sha256;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Pattern;

/**
 * Archivio su cartella locale, per test e per chi non ha IPFS. Il riferimento è {@code file:<sha256>.json}: finisce sulla
 * blockchain, quindi non contiene il percorso, che può rivelare il nome dell'utente (rnf-28).
 */
public class FileSystemArchive implements SbomArchive {

    private static final Pattern REFERENCE = Pattern.compile("file:[0-9a-f]{64}\\.json");

    private final Path directory;

    public FileSystemArchive(Path directory) {
        this.directory = directory.toAbsolutePath();
    }

    /** true se il riferimento ha la forma {@code file:<sha256>.json}, senza cartelle. */
    private static boolean isReference(String sbomRef) {
        return REFERENCE.matcher(sbomRef).matches();
    }

    @Override
    public String store(byte[] sbom) {
        try {
            Files.createDirectories(directory);
            String name = Sha256.sha256(sbom) + ".json";
            Files.write(directory.resolve(name), sbom);
            return "file:" + name;
        } catch (IOException e) {
            throw new ArchiveUnreachableException("Impossibile scrivere nella cartella dell'archivio locale " + directory,
                    "verificare che il percorso sia una cartella, i permessi di scrittura e lo spazio su disco", e);
        }
    }

    @Override
    public byte[] retrieve(String sbomRef) {
        if (!sbomRef.startsWith("file:")) {
            throw new BeGrapeException("Il riferimento " + sbomRef + " non è un file locale",
                    "usare un archivio adatto al riferimento (ipfs:// per IPFS, file: per il file system)");
        }
        if (!isReference(sbomRef)) {
            throw new BeGrapeException("Il riferimento " + sbomRef + " non è valido per l'archivio locale",
                    "usare un riferimento nella forma file:<sha256>.json, senza cartelle");
        }
        try {
            return Files.readAllBytes(directory.resolve(sbomRef.substring("file:".length())));
        } catch (IOException e) {
            throw new ArchiveUnreachableException("Impossibile leggere " + sbomRef + " nella cartella dell'archivio locale " + directory,
                    "verificare che la cartella sia quella usata per la registrazione, che il file esista "
                            + "e i permessi di lettura su file e cartella", e);
        }
    }
}
