package it.team34.begrape.types;

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import it.team34.begrape.errors.InvalidPurlException;

import java.util.Locale;

/** Normalizzazione dei purl (rnf-13): la libreria calcola sempre l'id in catena dalla forma canonica. */
public final class Purl {

    private Purl() {
    }

    /** Forma canonica; lancia {@link InvalidPurlException} se non è un purl con versione. */
    public static String canonicalize(String purl) {
        try {
            PackageURL p = new PackageURL(purl.trim());
            if (p.getVersion() == null || p.getVersion().isBlank()) {
                throw new InvalidPurlException(purl);
            }
            return p.canonicalize();
        } catch (MalformedPackageURLException | NullPointerException e) {
            throw new InvalidPurlException(String.valueOf(purl));
        }
    }

    public static boolean isValid(String purl) {
        try {
            canonicalize(purl);
            return true;
        } catch (InvalidPurlException e) {
            return false;
        }
    }

    /** rf-06_10: le versioni SNAPSHOT non vengono registrate. */
    public static boolean isSnapshot(String purl) {
        return purl.toUpperCase(Locale.ROOT).contains("-SNAPSHOT");
    }
}
