package it.team34.begrape.registry;

import org.web3j.utils.Numeric;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;

/** Vulnerability ID <-> contract bytes32: left-aligned ASCII, zero-padded. */
public final class IdCodec {

    private IdCodec() {
    }

    public static byte[] encode(String id) {
        return Arrays.copyOf(id.getBytes(StandardCharsets.US_ASCII), 32);
    }

    public static String decode(byte[] bytes) {
        int n = 0;
        while (n < bytes.length && bytes[n] != 0) {
            n++;
        }
        return new String(bytes, 0, n, StandardCharsets.US_ASCII);
    }

    public static String decode(String hex) {
        return decode(Numeric.hexStringToByteArray(hex));
    }
}
