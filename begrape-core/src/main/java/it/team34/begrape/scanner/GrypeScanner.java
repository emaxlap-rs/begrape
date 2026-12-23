package it.team34.begrape.scanner;

import it.team34.begrape.errors.IncompatibleScannerException;
import it.team34.begrape.interfaces.Scanner;
import it.team34.begrape.sbom.SbomWriter;
import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.Vulnerability;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

public class GrypeScanner implements Scanner {

    public static final String MINIMUM_VERSION = "0.115.0";

    private final Path executable;
    private final Duration timeout;
    private String version;

    public GrypeScanner(Path executable, Duration timeout) {
        this.executable = executable;
        this.timeout = timeout;
    }

    /** Restituisce false se il comando non esiste o non risponde; eccezione se la versione è troppo vecchia. */
    @Override
    public boolean isAvailable() throws IncompatibleScannerException {
        try {
            version();
            return true;
        } catch (IncompatibleScannerException e) {
            if (version != null) {
                throw e;
            }
            return false;
        }
    }

    @Override
    public synchronized String version() {
        if (version == null) {
            version = GrypeOutputReader.version(
                    run(List.of("version", "-o", "json"), Duration.ofSeconds(30))
            );
        }
        if (!GrypeOutputReader.versionIsAtLeast(version, MINIMUM_VERSION)) {
            throw new IncompatibleScannerException("Grype " + version + " è più vecchio della versione minima supportata: " + MINIMUM_VERSION);
        }
        return version;
    }

    @Override
    public Optional<String> databaseDate() {
        try {
            return GrypeOutputReader.databaseDate(
                    // Usiamo la versione con maxExitCode perché se il database è scaduto Grype termina con codice 1
                    // ma restituisce comunque json valido in stdin, l'errore arriva all'utente tramite scan().
                    run(List.of("db", "status", "-o", "json"), Duration.ofSeconds(30), 1)
            );
        } catch (IncompatibleScannerException e) {
            return Optional.empty();
        }
    }

    @Override
    public List<Vulnerability> scan(SbomDocument sbom) {
        Path file = null;
        try {
            file = Files.createTempFile("begrape-sbom", ".json");
            Files.write(file, SbomWriter.write(sbom));
            return scan(file);
        }
        catch (IOException e) {
            throw new IncompatibleScannerException("Impossibile scrivere la SBOM temporanea per Grype: " + e.getMessage());
        }
        finally {
            if (file != null) {
                // Lasciato così per semplicità, lo so che andrebbe fatto meglio usando java.nio.file.Files.delete()
                file.toFile().delete();
            }
        }
    }

    public List<Vulnerability> scan(Path sbom) {
        version();
        return GrypeOutputReader.vulnerabilities(
                run(List.of("sbom:" + sbom.toAbsolutePath(), "-o", "json", "--by-cve"), timeout)
        );
    }

    private String run(List<String> args, Duration timeout) {
        return run(args, timeout, 0);
    }

    private String run(List<String> args, Duration timeout, int maxExitCode) {
        List<String> command = new ArrayList<>();
        command.add(executable.toString());
        command.addAll(args);
        Process p;
        try {
            ProcessBuilder builder = new ProcessBuilder(command);
            builder.environment().put("NO_COLOR", "1");
            builder.environment().put("GRYPE_FAIL_ON_SEVERITY", "");
            p = builder.start();
        } catch (IOException e) {
            throw new IncompatibleScannerException("Il comando " + executable + " non è disponibile");
        }
        CompletableFuture<String> output = CompletableFuture.supplyAsync(() -> read(p.getInputStream()));
        CompletableFuture<String> errors = CompletableFuture.supplyAsync(() -> read(p.getErrorStream()));
        try {
            if (!p.waitFor(timeout.toMillis(), TimeUnit.MILLISECONDS)) {
                p.destroyForcibly();
                throw new IncompatibleScannerException("Grype non ha terminato entro " + timeout.toSeconds() + " s");
            }
            if (p.exitValue() < 0 || p.exitValue() > maxExitCode) {
                throw new IncompatibleScannerException("Grype ha terminato con codice errore " + p.exitValue() +
                        ": " + errors.join().strip());
            }
            return output.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            p.destroyForcibly();
            throw new IncompatibleScannerException("Analisi di Grype interrotta");
        }
    }

    private static String read(java.io.InputStream is) {
        try {
            return new String(is.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "";
        }
    }
}
