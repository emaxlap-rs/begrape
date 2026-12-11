package it.team34.begrape.scanner;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.dominio.Purl;
import it.team34.begrape.dominio.Vulnerabilita;
import it.team34.begrape.errori.ScannerNonCompatibileException;

import java.io.IOException;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;

/** Parsing tollerante dell'output JSON di Grype (rf-02_05). */
public final class LettoreReportGrype {

    private static final ObjectMapper JSON = new ObjectMapper();

    private LettoreReportGrype() {
    }

    /** {@code matches[].vulnerability.id/.severity} e {@code artifact.purl}; id in maiuscolo, senza duplicati. */
    public static List<Vulnerabilita> vulnerabilita(String json) {
        JsonNode radice = albero(json);
        Set<Vulnerabilita> risultato = new LinkedHashSet<>();
        for (JsonNode m : radice.path("matches")) {
            String id = m.path("vulnerability").path("id").asText("").trim().toUpperCase(Locale.ROOT);
            String purl = m.path("artifact").path("purl").asText("");
            if (id.isEmpty() || purl.isEmpty()) {
                continue;
            }
            purl = Purl.valido(purl) ? Purl.canonico(purl) : purl;
            risultato.add(new Vulnerabilita(id, purl, Gravita.da(m.path("vulnerability").path("severity").asText())));
        }
        return List.copyOf(risultato);
    }

    /** Campo {@code version} di {@code grype version -o json}. */
    public static String versione(String json) {
        return albero(json).path("version").asText("");
    }

    /** Data di costruzione della base dati da {@code grype db status -o json}: {@code built}, o in alternativa altri nomi noti. */
    public static Optional<String> dataBaseDati(String json) {
        JsonNode r = albero(json);
        for (String campo : List.of("built", "buildDate", "build_date", "Built")) {
            if (r.hasNonNull(campo)) {
                return Optional.of(r.get(campo).asText());
            }
        }
        return Optional.empty();
    }

    /** true se {@code versione} ≥ {@code minima} confrontando i numeri puntati. */
    public static boolean almeno(String versione, String minima) {
        int[] a = numeri(versione);
        int[] b = numeri(minima);
        for (int i = 0; i < 3; i++) {
            if (a[i] != b[i]) {
                return a[i] > b[i];
            }
        }
        return true;
    }

    private static int[] numeri(String v) {
        int[] n = new int[3];
        String[] parti = v.replaceFirst("^v", "").split("[.\\-+]");
        for (int i = 0; i < 3 && i < parti.length; i++) {
            try {
                n[i] = Integer.parseInt(parti[i]);
            } catch (NumberFormatException e) {
                n[i] = 0;
            }
        }
        return n;
    }

    private static JsonNode albero(String json) {
        try {
            return JSON.readTree(json);
        } catch (IOException e) {
            throw new ScannerNonCompatibileException("L'output di Grype non è JSON leggibile: " + e.getMessage());
        }
    }
}
