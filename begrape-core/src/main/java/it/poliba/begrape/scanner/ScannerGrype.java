package it.poliba.begrape.scanner;

import it.poliba.begrape.dominio.DocumentoSbom;
import it.poliba.begrape.dominio.Vulnerabilita;
import it.poliba.begrape.errori.ScannerNonCompatibileException;
import it.poliba.begrape.porte.Scanner;
import it.poliba.begrape.sbom.ScrittoreSbom;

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

/** Grype come processo esterno (rnf-22, rnf-32). */
public class ScannerGrype implements Scanner {

    public static final String VERSIONE_MINIMA = "0.115.0";

    private final Path eseguibile;
    private final Duration timeout;
    private String versione;

    public ScannerGrype(Path eseguibile, Duration timeout) {
        this.eseguibile = eseguibile;
        this.timeout = timeout;
    }

    /** false se il comando non esiste o non risponde; eccezione se la versione è troppo vecchia. */
    @Override
    public boolean disponibile() {
        try {
            versione();
            return true;
        } catch (ScannerNonCompatibileException e) {
            if (versione != null) {
                throw e;
            }
            return false;
        }
    }

    @Override
    public synchronized String versione() {
        if (versione == null) {
            String v = LettoreReportGrype.versione(esegui(List.of("version", "-o", "json"), Duration.ofSeconds(30)));
            if (!LettoreReportGrype.almeno(v, VERSIONE_MINIMA)) {
                versione = v;
                throw new ScannerNonCompatibileException("Grype " + v + " è più vecchio della versione minima " + VERSIONE_MINIMA);
            }
            versione = v;
        }
        return versione;
    }

    @Override
    public Optional<String> dataBaseDati() {
        try {
            return LettoreReportGrype.dataBaseDati(esegui(List.of("db", "status", "-o", "json"), Duration.ofSeconds(30)));
        } catch (ScannerNonCompatibileException e) {
            return Optional.empty();
        }
    }

    @Override
    public List<Vulnerabilita> analizza(DocumentoSbom sbom) {
        Path file = null;
        try {
            file = Files.createTempFile("begrape-sbom", ".json");
            Files.write(file, ScrittoreSbom.scrivi(sbom));
            return analizza(file);
        } catch (IOException e) {
            throw new ScannerNonCompatibileException("Impossibile scrivere la SBOM temporanea per Grype: " + e.getMessage());
        } finally {
            if (file != null) {
                file.toFile().delete();
            }
        }
    }

    /** Analizza un file SBOM già scritto (il plugin passa target/begrape/bom.json). */
    public List<Vulnerabilita> analizza(Path sbom) {
        // niente --fail-on: la decisione sulla soglia la prende il plugin
        return LettoreReportGrype.vulnerabilita(
                esegui(List.of("sbom:" + sbom.toAbsolutePath(), "-o", "json", "--by-cve"), timeout));
    }

    private String esegui(List<String> argomenti, Duration limite) {
        List<String> comando = new ArrayList<>();
        comando.add(eseguibile.toString());
        comando.addAll(argomenti);
        Process p;
        try {
            p = new ProcessBuilder(comando).start();
        } catch (IOException e) {
            throw new ScannerNonCompatibileException("Il comando " + eseguibile + " non è disponibile");
        }
        var uscita = CompletableFuture.supplyAsync(() -> leggi(p.getInputStream()));
        var errori = CompletableFuture.supplyAsync(() -> leggi(p.getErrorStream()));
        try {
            if (!p.waitFor(limite.toMillis(), TimeUnit.MILLISECONDS)) {
                p.destroyForcibly();
                throw new ScannerNonCompatibileException("Grype non ha terminato entro " + limite.toSeconds() + " s");
            }
            if (p.exitValue() != 0) {
                throw new ScannerNonCompatibileException("Grype è terminato con codice " + p.exitValue() + ": "
                        + errori.join().strip());
            }
            return uscita.join();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            p.destroyForcibly();
            throw new ScannerNonCompatibileException("Analisi di Grype interrotta");
        }
    }

    private static String leggi(java.io.InputStream in) {
        try (in) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "";
        }
    }
}
