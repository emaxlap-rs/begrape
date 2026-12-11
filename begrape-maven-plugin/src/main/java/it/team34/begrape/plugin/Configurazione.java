package it.team34.begrape.plugin;

import it.team34.begrape.BeGrape;
import it.team34.begrape.dominio.Gravita;

import java.io.IOException;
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
public record Configurazione(Gravita soglia, String urlNodo, String indirizzoRegistro, boolean falliSeRegistroIrraggiungibile,
                             String percorsoGrype, String urlIpfs, Duration timeout,
                             Optional<String> chiaveRegistrante, Optional<String> chiaveSegnalatore) {

    @Override
    public String toString() {
        // mai le chiavi nei log (rnf-10)
        return "Configurazione[soglia=" + soglia.testo() + ", urlNodo=" + urlNodo + ", indirizzoRegistro=" + indirizzoRegistro
                + ", registrante=" + chiaveRegistrante.isPresent() + ", segnalatore=" + chiaveSegnalatore.isPresent() + "]";
    }

    /** Valori grezzi dei parametri Maven: {@code null} se non indicati. */
    public record Grezza(String soglia, String urlNodo, String indirizzoRegistro, Boolean falliSeRegistroIrraggiungibile,
                         String percorsoGrype, String urlIpfs, Integer timeoutSecondi,
                         String fileChiaveRegistrante, String fileChiaveSegnalatore) {
    }

    public static Configurazione risolvi(Grezza g, Map<String, String> ambiente, Path cartellaProgetto) {
        return new Configurazione(
                soglia(g.soglia()),
                primo(g.urlNodo(), ambiente.get("BEGRAPE_URL_NODO"), BeGrape.URL_NODO),
                indirizzo(primo(g.indirizzoRegistro(), ambiente.get("BEGRAPE_INDIRIZZO_REGISTRO"), BeGrape.INDIRIZZO_REGISTRO)),
                g.falliSeRegistroIrraggiungibile() == null || g.falliSeRegistroIrraggiungibile(),
                primo(g.percorsoGrype(), ambiente.get("BEGRAPE_PERCORSO_GRYPE"), "grype"),
                primo(g.urlIpfs(), ambiente.get("BEGRAPE_URL_IPFS"), BeGrape.URL_IPFS),
                timeout(g.timeoutSecondi()),
                chiave("begrape.fileChiaveRegistrante", g.fileChiaveRegistrante(), ambiente.get("BEGRAPE_CHIAVE_REGISTRANTE"), cartellaProgetto),
                chiave("begrape.fileChiaveSegnalatore", g.fileChiaveSegnalatore(), ambiente.get("BEGRAPE_CHIAVE_SEGNALATORE"), cartellaProgetto));
    }

    static String primo(String parametro, String ambiente, String predefinito) {
        if (parametro != null && !parametro.isBlank()) {
            return parametro.trim();
        }
        if (ambiente != null && !ambiente.isBlank()) {
            return ambiente.trim();
        }
        return predefinito;
    }

    static Gravita soglia(String valore) {
        String v = valore == null ? "high" : valore.trim().toLowerCase(Locale.ROOT);
        return switch (v) {
            case "low", "medium", "high", "critical" -> Gravita.da(v);
            default -> throw new ParametroNonValidoException("begrape.soglia", "valore \"" + valore + "\" non ammesso",
                    "usare low, medium, high o critical (predefinito high)");
        };
    }

    private static String indirizzo(String v) {
        if (!v.matches("0x[0-9a-fA-F]{40}")) {
            throw new ParametroNonValidoException("begrape.indirizzoRegistro", "\"" + v + "\" non è un indirizzo EVM",
                    "indicare l'indirizzo del registro (0x seguito da 40 cifre esadecimali)");
        }
        return v;
    }

    private static Duration timeout(Integer secondi) {
        int s = secondi == null ? 30 : secondi;
        if (s <= 0) {
            throw new ParametroNonValidoException("begrape.timeoutSecondi", "deve essere positivo", "indicare un numero di secondi, per esempio 30");
        }
        return Duration.ofSeconds(s);
    }

    /** Chiave da file fuori dal progetto, altrimenti dalla variabile d'ambiente (rnf-10). */
    static Optional<String> chiave(String parametro, String file, String ambiente, Path cartellaProgetto) {
        if (file != null && !file.isBlank()) {
            Path p = Path.of(file).toAbsolutePath().normalize();
            if (p.startsWith(cartellaProgetto.toAbsolutePath().normalize())) {
                throw new ParametroNonValidoException(parametro, "il file della chiave è dentro il progetto (" + p + ")",
                        "spostarlo fuori dalla cartella del progetto o usare la variabile d'ambiente: le chiavi non devono finire nel repository");
            }
            if (!Files.isRegularFile(p)) {
                throw new ParametroNonValidoException(parametro, "il file " + p + " non esiste",
                        "indicare il percorso di un file esistente con la chiave privata esadecimale");
            }
            try {
                return Optional.of(valida(parametro, Files.readString(p, StandardCharsets.UTF_8)));
            } catch (IOException e) {
                throw new ParametroNonValidoException(parametro, "il file " + p + " non è leggibile", "controllarne i permessi");
            }
        }
        return Optional.ofNullable(ambiente).filter(a -> !a.isBlank()).map(a -> valida(parametro, a));
    }

    private static String valida(String parametro, String chiave) {
        String c = chiave.trim();
        if (!c.matches("(0x)?[0-9a-fA-F]{64}")) {
            // il messaggio non riporta il valore: potrebbe essere una chiave scritta male
            throw new ParametroNonValidoException(parametro, "la chiave non è nel formato esadecimale di 32 byte",
                    "controllare il contenuto del file o della variabile d'ambiente");
        }
        return c;
    }
}
