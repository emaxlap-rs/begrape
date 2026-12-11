package it.team34.begrape.sbom;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;

/** SHA-256 in esadecimale minuscolo (rf-06_06, rf-11_01). */
public final class Impronta {

    private Impronta() {
    }

    public static String sha256(byte[] dati) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(dati));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 è obbligatorio in ogni JDK", e);
        }
    }
}
