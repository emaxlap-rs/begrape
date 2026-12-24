package it.team34.begrape.daemon;

import it.team34.begrape.errors.BeGrapeException;

import java.io.IOException;
import java.io.Reader;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Configurazione del demone da {@code daemon.properties}. Il demone non usa chiavi private (rnf-31): se il file ne
 * contiene una, si rifiuta di partire.
 *
 * @param timeout        attesa massima per il nodo
 * @param webhookTimeout attesa massima per ogni tentativo del webhook, più breve perché l'invio blocca la ricezione
 */
public record DaemonConfiguration(String nodeUrl, String registryAddress, Set<String> watchedPurls, String channel,
                                  Optional<URI> webhookUrl, Duration webhookTimeout, Optional<Path> logFile,
                                  Duration timeout) {

    /** Anvil locale; deve restare uguale al predefinito della facciata BeGrape. */
    static final String DEFAULT_NODE_URL = "http://127.0.0.1:8545";
    /** Indirizzo del primo deploy su un Anvil appena avviato; deve restare uguale al predefinito della facciata BeGrape. */
    static final String DEFAULT_REGISTRY_ADDRESS = "0x5FbDB2315678afecb367f032d93F642f64180aa3";

    private static final Set<String> SUSPICIOUS = Set.of("chiave", "key", "privat", "secret", "segreto", "password", "mnemonic");

    public static DaemonConfiguration read(Path file, Map<String, String> environment) {
        Properties p = new Properties();
        try (Reader r = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            p.load(r);
        } catch (IOException | IllegalArgumentException e) {
            throw new BeGrapeException("Il file di configurazione " + file + " non è leggibile",
                    "indicare un file esistente con --config daemon.properties", e);
        }
        rejectKeys(p);
        String channel = value(p, "channel").orElse("log");
        if (!channel.equals("log") && !channel.equals("webhook")) {
            throw new BeGrapeException("Il canale \"" + channel + "\" non esiste", "usare channel=log oppure channel=webhook");
        }
        Optional<URI> webhookUrl = value(p, "webhook.url").map(DaemonConfiguration::webhookUri);
        if (channel.equals("webhook") && webhookUrl.isEmpty()) {
            throw new BeGrapeException("Con channel=webhook manca webhook.url", "aggiungere webhook.url=https://... al file");
        }
        Set<String> purls = Arrays.stream(p.getProperty("purl.watched", "").split(","))
                .map(String::trim).filter(s -> !s.isEmpty()).collect(Collectors.toCollection(LinkedHashSet::new));
        if (purls.isEmpty()) {
            throw new BeGrapeException("purl.watched è vuoto", "indicare i purl da osservare separati da virgola");
        }
        String registryAddress = setting(p, "registryAddress", environment, "BEGRAPE_REGISTRY_ADDRESS", DEFAULT_REGISTRY_ADDRESS);
        if (!registryAddress.matches("0x[0-9a-fA-F]{40}")) {
            // Il nodo rifiuterebbe il filtro degli eventi solo dopo l'avvio e il demone resterebbe acceso senza ricevere nulla.
            throw new BeGrapeException("L'indirizzo del registro \"" + registryAddress + "\" non è valido",
                    "indicare in registryAddress 0x seguito da 40 cifre esadecimali");
        }
        return new DaemonConfiguration(
                setting(p, "nodeUrl", environment, "BEGRAPE_NODE_URL", DEFAULT_NODE_URL), registryAddress,
                Collections.unmodifiableSet(purls), channel, webhookUrl, seconds(p, "webhook.timeoutSeconds", 5),
                value(p, "log.file").map(Path::of), seconds(p, "timeoutSeconds", 30));
    }

    private static void rejectKeys(Properties p) {
        for (String name : p.stringPropertyNames()) {
            String n = name.toLowerCase(Locale.ROOT);
            if (SUSPICIOUS.stream().anyMatch(n::contains) || p.getProperty(name).trim().matches("(0x)?[0-9a-fA-F]{64}")) {
                throw new BeGrapeException("La proprietà " + name + " sembra una chiave privata: il demone non usa chiavi",
                        "toglierla dal file; il demone legge soltanto il registro (rnf-31)");
            }
        }
    }

    private static Optional<String> value(Properties p, String name) {
        return Optional.ofNullable(p.getProperty(name)).map(String::trim).filter(s -> !s.isEmpty());
    }

    /** File, poi variabile d'ambiente, poi predefinito. Docker Compose può passare la variabile vuota: vale come assente. */
    private static String setting(Properties p, String name, Map<String, String> environment, String variable,
                                  String defaultValue) {
        return value(p, name)
                .or(() -> Optional.ofNullable(environment.get(variable)).map(String::trim).filter(s -> !s.isEmpty()))
                .orElse(defaultValue);
    }

    /** Il messaggio non riporta l'URL: il percorso può contenere un token. */
    private static URI webhookUri(String url) {
        try {
            return URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new BeGrapeException("webhook.url non è un indirizzo valido",
                    "correggere webhook.url, per esempio https://ntfy.sh/argomento");
        }
    }

    private static Duration seconds(Properties p, String name, int defaultValue) {
        try {
            int seconds = value(p, name).map(Integer::parseInt).orElse(defaultValue);
            if (seconds > 0) {
                return Duration.ofSeconds(seconds);
            }
        } catch (NumberFormatException e) {
            // stesso errore dei valori non positivi
        }
        throw new BeGrapeException(name + " non è un numero di secondi maggiore di zero",
                "indicare i secondi, per esempio " + name + "=" + defaultValue);
    }
}
