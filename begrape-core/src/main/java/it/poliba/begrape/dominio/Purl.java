package it.poliba.begrape.dominio;

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import it.poliba.begrape.errori.PurlNonValidoException;

/** Normalizzazione dei purl (rnf-13): la libreria calcola l'id on-chain sempre sulla forma canonica. */
public final class Purl {

    private Purl() {
    }

    /** Forma canonica; lancia {@link PurlNonValidoException} se non è un purl con versione. */
    public static String canonico(String purl) {
        try {
            PackageURL p = new PackageURL(purl.trim());
            if (p.getVersion() == null || p.getVersion().isBlank()) {
                throw new PurlNonValidoException(purl);
            }
            return p.canonicalize();
        } catch (MalformedPackageURLException | NullPointerException e) {
            throw new PurlNonValidoException(String.valueOf(purl));
        }
    }

    public static boolean valido(String purl) {
        try {
            canonico(purl);
            return true;
        } catch (PurlNonValidoException e) {
            return false;
        }
    }

    /** rf-06_10: le versioni SNAPSHOT non si registrano. */
    public static boolean snapshot(String purl) {
        return purl.toUpperCase(java.util.Locale.ROOT).contains("-SNAPSHOT");
    }
}
