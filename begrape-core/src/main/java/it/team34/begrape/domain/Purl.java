package it.team34.begrape.domain;

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import it.team34.begrape.error.InvalidPurlException;

import java.util.Locale;

/** Purl normalization (rnf-13): the library always computes the on-chain id from the canonical form. */
public final class Purl {

    private Purl() {
    }

    /** Canonical form; throws {@link InvalidPurlException} if it is not a purl with a version. */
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

    /** rf-06_10: SNAPSHOT versions are not registered. */
    public static boolean isSnapshot(String purl) {
        return purl.toUpperCase(Locale.ROOT).contains("-SNAPSHOT");
    }
}
