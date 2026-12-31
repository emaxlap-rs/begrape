package it.team34.begrape.scanner;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import it.team34.begrape.errors.IncompatibleScannerException;
import it.team34.begrape.types.Purl;
import it.team34.begrape.types.Severity;
import it.team34.begrape.types.Vulnerability;

import java.util.*;

public final class GrypeOutputReader {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private GrypeOutputReader() {}

    public static List<Vulnerability> vulnerabilities(String json) {
        JsonNode root = toTree(json);
        Set<Vulnerability> result = new LinkedHashSet<>();

        JsonNode matches = root.path("matches");
        if (!matches.isArray()) {
            throw new IncompatibleScannerException("Report Grype non presenta l'array 'matches'");
        }

        for (JsonNode n : matches) {
            String id = n.path("vulnerability")
                    .path("id")
                    .asText("")
                    .trim();
            String purl = n.path("artifact")
                    .path("purl").asText("");
            if (id.isEmpty() || purl.isEmpty()) {
                continue;
            }
            purl = Purl.isValid(purl) ? Purl.canonicalize(purl) : purl;
            result.add(new Vulnerability(id, purl, Severity.from(
                    n.path("vulnerability").path("severity").asText()
            )));
        }
        return List.copyOf(result);
    }

    public static String version(String json) {
        return toTree(json).path("version").asText("");
    }

    public static Optional<String> databaseDate(String json) {
        JsonNode root = toTree(json);
        return root.hasNonNull("built") ?
                Optional.of(root.get("built").asText()) :
                Optional.empty();
    }

    public static boolean versionIsAtLeast(String version, String anotherVersion) {
        int[] a = versionToNumbers(version);
        int[] b = versionToNumbers(anotherVersion);
        for (int i = 0; i < 3; i++) {
            if (a[i] != b[i]) return a[i] > b[i];
        }
        return true;
    }

    private static int[] versionToNumbers(String version) {
        int[] res = new int[3];
        String[] substrings = version.trim()
                .replaceFirst("^[vV]", "")
                .split("[.\\-+]");
        for (int i = 0; i < 3 && i < substrings.length; i++) {
            try {
                res[i] = Integer.parseInt(substrings[i]);
            } catch (NumberFormatException e) {
                res[i] = 0;
            }
        }
        return res;
    }

    private static JsonNode toTree(String json) {
        try {
            return MAPPER.readTree(json);
        } catch (JsonProcessingException e) {
            throw new IncompatibleScannerException("L'output di Grype non è in formato JSON valido: " + e.getMessage());
        }
    }
}
