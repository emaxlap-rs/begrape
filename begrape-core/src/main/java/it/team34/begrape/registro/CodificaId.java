package it.team34.begrape.registro;

import org.web3j.utils.Numeric;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Id di vulnerabilità ↔ bytes32 del contratto: ASCII allineato a sinistra, completato con zeri. */
public final class CodificaId {

    private CodificaId() {
    }

    public static byte[] codifica(String id) {
        return Arrays.copyOf(id.getBytes(StandardCharsets.US_ASCII), 32);
    }

    public static String decodifica(byte[] b) {
        int n = 0;
        while (n < b.length && b[n] != 0) {
            n++;
        }
        return new String(b, 0, n, StandardCharsets.US_ASCII);
    }

    public static String decodifica(String hex) {
        return decodifica(Numeric.hexStringToByteArray(hex));
    }
}
