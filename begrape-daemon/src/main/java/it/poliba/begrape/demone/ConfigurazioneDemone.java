package it.poliba.begrape.demone;

import it.poliba.begrape.BeGrape;
import it.poliba.begrape.errori.BeGrapeException;

import java.io.IOException;
import java.io.Reader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Configurazione del demone da {@code demone.properties}. Il demone non usa chiavi private (rnf-31): se il file ne
 * contiene una, si rifiuta di partire.
 */
public record ConfigurazioneDemone(String urlNodo, String indirizzoRegistro, Set<String> purlOsservati, String canale,
                                   Optional<URI> webhook, Optional<Path> fileLog, Duration timeout) {

    private static final Set<String> SOSPETTE = Set.of("chiave", "key", "privat", "secret", "segreto", "password", "mnemonic", "mnemonico");

    public static ConfigurazioneDemone leggi(Path file, Map<String, String> ambiente) {
        Properties p = new Properties();
        try (Reader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            p.load(r);
        } catch (IOException e) {
            throw new BeGrapeException("Il file di configurazione " + file + " non è leggibile",
                    "indicare un file esistente con --config demone.properties");
        }
        for (String nome : p.stringPropertyNames()) {
            String n = nome.toLowerCase(Locale.ROOT);
            String v = p.getProperty(nome).trim();
            if (SOSPETTE.stream().anyMatch(n::contains) || v.matches("(0x)?[0-9a-fA-F]{64}")) {
                throw new BeGrapeException("La proprietà " + nome + " sembra una chiave privata: il demone non usa chiavi",
                        "toglierla dal file; il demone legge soltanto il registro (rnf-31)");
            }
        }
        String canale = p.getProperty("canale", "log").trim();
        if (!canale.equals("log") && !canale.equals("webhook")) {
            throw new BeGrapeException("Il canale \"" + canale + "\" non esiste", "usare canale=log oppure canale=webhook");
        }
        Optional<URI> webhook = Optional.ofNullable(p.getProperty("webhook.url")).map(String::trim).filter(s -> !s.isEmpty()).map(URI::create);
        if (canale.equals("webhook") && webhook.isEmpty()) {
            throw new BeGrapeException("Con canale=webhook manca webhook.url", "aggiungere webhook.url=https://... al file");
        }
        Set<String> purl = Arrays.stream(p.getProperty("purl.osservati", "").split(","))
                .map(String::trim).filter(s -> !s.isEmpty()).collect(Collectors.toCollection(LinkedHashSet::new));
        if (purl.isEmpty()) {
            throw new BeGrapeException("purl.osservati è vuoto", "indicare i purl da osservare separati da virgola");
        }
        String url = Optional.ofNullable(p.getProperty("urlNodo")).map(String::trim).filter(s -> !s.isEmpty())
                .orElse(ambiente.getOrDefault("BEGRAPE_URL_NODO", BeGrape.URL_NODO));
        String indirizzo = Optional.ofNullable(p.getProperty("indirizzoRegistro")).map(String::trim).filter(s -> !s.isEmpty())
                .orElse(ambiente.getOrDefault("BEGRAPE_INDIRIZZO_REGISTRO", BeGrape.INDIRIZZO_REGISTRO));
        int secondi;
        try {
            secondi = Integer.parseInt(p.getProperty("timeoutSecondi", "30").trim());
        } catch (NumberFormatException e) {
            throw new BeGrapeException("timeoutSecondi non è un numero", "indicare i secondi, per esempio timeoutSecondi=30");
        }
        Optional<Path> fileLog = Optional.ofNullable(p.getProperty("log.file")).map(String::trim).filter(s -> !s.isEmpty()).map(Path::of);
        return new ConfigurazioneDemone(url, indirizzo, purl, canale, webhook, fileLog, Duration.ofSeconds(secondi));
    }
}
