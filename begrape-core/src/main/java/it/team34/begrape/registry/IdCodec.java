package it.team34.begrape.registry;

import it.team34.begrape.errors.InvalidIdentifierException;
import org.web3j.utils.Numeric;

import java.nio.charset.StandardCharsets;

/**
 * Conversione tra identificativo di vulnerabilità e {@code bytes32} del contratto:
 * caratteri ASCII allineati a sinistra e completati con zeri finali.
 */
public final class IdCodec {

    private static final int MAX_LENGTH = 32;

    private IdCodec() {
    }

    /** Codifica un identificativo ASCII stampabile (max 32 caratteri, senza spazi né caratteri di controllo). */
    public static byte[] encode(String id) {
        if (id == null || id.isEmpty() || id.length() > MAX_LENGTH) {
            throw new InvalidIdentifierException(id);
        }
        byte[] result = new byte[MAX_LENGTH];
        for (int i = 0; i < id.length(); i++) {
            char c = id.charAt(i);
            if (c <= 0x20 || c >= 0x7F) {
                throw new InvalidIdentifierException(id);
            }
            result[i] = (byte) c;
        }
        return result;
    }

    /** Decodifica un array di byte troncando agli zeri finali. */
    public static String decode(byte[] bytes) {
        int n = 0;
        while (n < bytes.length && bytes[n] != 0) {
            n++;
        }
        return new String(bytes, 0, n, StandardCharsets.US_ASCII);
    }

    /** Decodifica una stringa esadecimale in un identificativo ASCII. */
    public static String decode(String hex) {
        return decode(Numeric.hexStringToByteArray(hex));
    }
}
