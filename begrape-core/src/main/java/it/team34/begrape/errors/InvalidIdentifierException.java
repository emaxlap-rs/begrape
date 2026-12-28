package it.team34.begrape.errors;

import java.util.stream.Collectors;

/** Identificativo di vulnerabilità non codificabile nel bytes32 del contratto. */
public class InvalidIdentifierException extends BeGrapeException {
    public InvalidIdentifierException(String id) {
        super("L'identificativo di vulnerabilità \"" + escape(id) + "\" è nullo o vuoto, supera 32 caratteri oppure"
                        + " contiene caratteri non ASCII, caratteri di controllo o spazi non consentiti",
                "usare da 1 a 32 caratteri ASCII stampabili senza spazi, per esempio CVE-2021-44228,"
                        + " GHSA-jfh8-c2jp-5v3q o PYSEC-2021-19");
    }

    /** Sostituisce con sequenze di escape i caratteri che nei log aprirebbero nuove righe o ne altererebbero la resa. */
    private static String escape(String id) {
        return String.valueOf(id).codePoints()
                .mapToObj(c -> isUnsafe(c) ? String.format("\\u%04X", c) : Character.toString(c))
                .collect(Collectors.joining());
    }

    private static boolean isUnsafe(int c) {
        return switch (Character.getType(c)) {
            case Character.CONTROL, Character.FORMAT, Character.LINE_SEPARATOR, Character.PARAGRAPH_SEPARATOR -> true;
            default -> false;
        };
    }
}
