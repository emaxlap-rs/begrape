package it.team34.begrape.plugin;

import it.team34.begrape.types.Severity;

import java.io.IOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * Parametri del plugin già validati (§7.2). Ogni valore arriva dal parametro Maven, altrimenti dalla variabile
 * d'ambiente, altrimenti dal predefinito. Le chiavi restano qui e non vengono mai stampate (rnf-10).
 */
public record PluginConfiguration(Severity threshold, String nodeUrl, String registryAddress,
                                  boolean failIfRegistryUnreachable, String grypePath, String ipfsUrl,
                                  Duration timeout, Optional<String> registrantKey, Optional<String> reporterKey) {

    /** Valori predefiniti (§7.2). */
    public static final String DEFAULT_NODE_URL = "http://127.0.0.1:8545";
    public static final String DEFAULT_REGISTRY_ADDRESS = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
    public static final String DEFAULT_IPFS_URL = "http://127.0.0.1:5001";
    public static final String DEFAULT_GRYPE_PATH = "grype";
    public static final int DEFAULT_TIMEOUT_SECONDS = 30;
    private static final String KEY_FORMAT = "(0x)?[0-9a-fA-F]{64}";

    @Override
    public String toString() {
        // mai le chiavi nei log (rnf-10)
        return "PluginConfiguration[threshold=" + threshold.text() + ", nodeUrl=" + nodeUrl
                + ", registryAddress=" + registryAddress + ", registrant=" + registrantKey.isPresent()
                + ", reporter=" + reporterKey.isPresent() + "]";
    }

    /** Valori grezzi dei parametri Maven: {@code null} se non indicati. */
    public record Raw(String threshold, String nodeUrl, String registryAddress, Boolean failIfRegistryUnreachable,
                      String grypePath, String ipfsUrl, Integer timeoutSeconds,
                      String registrantKeyFile, String reporterKeyFile) {
    }

    public static PluginConfiguration resolve(Raw raw, Map<String, String> environment, Path projectDir) {
        return new PluginConfiguration(
                threshold(raw.threshold()),
                first(raw.nodeUrl(), environment.get("BEGRAPE_NODE_URL"), DEFAULT_NODE_URL),
                address(first(raw.registryAddress(), environment.get("BEGRAPE_REGISTRY_ADDRESS"), DEFAULT_REGISTRY_ADDRESS)),
                raw.failIfRegistryUnreachable() == null || raw.failIfRegistryUnreachable(),
                first(raw.grypePath(), environment.get("BEGRAPE_GRYPE_PATH"), DEFAULT_GRYPE_PATH),
                ipfsUrl(first(raw.ipfsUrl(), environment.get("BEGRAPE_IPFS_URL"), DEFAULT_IPFS_URL)),
                timeout(raw.timeoutSeconds()),
                key("begrape.registrantKeyFile", raw.registrantKeyFile(), environment.get("BEGRAPE_REGISTRANT_KEY"), projectDir),
                key("begrape.reporterKeyFile", raw.reporterKeyFile(), environment.get("BEGRAPE_REPORTER_KEY"), projectDir));
    }

    static String first(String parameter, String environment, String defaultValue) {
        if (parameter != null && !parameter.isBlank()) {
            return parameter.trim();
        }
        if (environment != null && !environment.isBlank()) {
            return environment.trim();
        }
        return defaultValue;
    }

    static Severity threshold(String value) {
        String v = value == null ? "high" : value.trim().toLowerCase(Locale.ROOT);
        return switch (v) {
            case "low", "medium", "high", "critical" -> Severity.from(v);
            default -> throw new InvalidParameterException("begrape.threshold", "valore \"" + value + "\" non ammesso",
                    "usare low, medium, high o critical (predefinito high)");
        };
    }

    private static String address(String value) {
        if (!value.matches("0x[0-9a-fA-F]{40}")) {
            // il messaggio non riporta il valore: potrebbe essere una chiave indicata per errore (rnf-10)
            throw new InvalidParameterException("begrape.registryAddress", "il valore non è un indirizzo EVM",
                    "indicare l'indirizzo del registro (0x seguito da 40 cifre esadecimali)");
        }
        return value;
    }

    private static String ipfsUrl(String value) {
        try {
            URI uri = URI.create(value);
            if ("file".equalsIgnoreCase(uri.getScheme())) {
                Path.of(uri);
            }
            return value;
        } catch (IllegalArgumentException e) {
            throw new InvalidParameterException("begrape.ipfsUrl", "\"" + value + "\" non è un URL valido",
                    "indicare l'URL completo, per esempio http://127.0.0.1:5001 oppure file:///percorso/archivio");
        }
    }

    private static Duration timeout(Integer seconds) {
        int s = seconds == null ? DEFAULT_TIMEOUT_SECONDS : seconds;
        if (s <= 0) {
            throw new InvalidParameterException("begrape.timeoutSeconds", "deve essere positivo",
                    "indicare un numero di secondi, per esempio 30");
        }
        return Duration.ofSeconds(s);
    }

    /** Chiave da file fuori dal progetto, altrimenti dalla variabile d'ambiente (rnf-10). */
    static Optional<String> key(String parameter, String file, String environment, Path projectDir) {
        if (file != null && !file.isBlank()) {
            if (file.trim().matches(KEY_FORMAT)) {
                // il messaggio non riporta il valore: è una chiave, non un percorso (rnf-10)
                throw new InvalidParameterException(parameter, "contiene una chiave privata invece del percorso di un file",
                        "scrivere la chiave in un file fuori dal progetto e indicarne il percorso, o usare la variabile d'ambiente");
            }
            Path p = Path.of(file).toAbsolutePath().normalize();
            if (p.startsWith(projectDir.toAbsolutePath().normalize())) {
                throw new InvalidParameterException(parameter, "il file della chiave è dentro il progetto (" + p + ")",
                        "spostarlo fuori dalla cartella del progetto o usare la variabile d'ambiente: le chiavi non devono finire nel repository");
            }
            if (!Files.isRegularFile(p)) {
                throw new InvalidParameterException(parameter, "il file " + p + " non esiste",
                        "indicare il percorso di un file esistente con la chiave privata esadecimale");
            }
            try {
                return Optional.of(validate(parameter, Files.readString(p, StandardCharsets.UTF_8)));
            } catch (IOException e) {
                throw new InvalidParameterException(parameter, "il file " + p + " non è leggibile",
                        "controllarne i permessi");
            }
        }
        return Optional.ofNullable(environment).filter(a -> !a.isBlank()).map(a -> validate(parameter, a));
    }

    private static String validate(String parameter, String key) {
        String c = key.trim();
        if (!c.matches(KEY_FORMAT)) {
            // il messaggio non riporta il valore: potrebbe essere una chiave scritta male
            throw new InvalidParameterException(parameter, "la chiave non è nel formato esadecimale di 32 byte",
                    "controllare il contenuto del file o della variabile d'ambiente");
        }
        return c;
    }
}
