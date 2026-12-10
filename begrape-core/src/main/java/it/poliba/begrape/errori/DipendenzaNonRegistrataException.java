package it.poliba.begrape.errori;

/** Il registro rifiuta una dipendenza non registrata (rf-06_03). */
public class DipendenzaNonRegistrataException extends BeGrapeException {
    public DipendenzaNonRegistrataException(String purl) {
        super("La dipendenza " + purl + " non è registrata nel registro", "registrare prima le dipendenze (la libreria lo fa in ordine topologico con registraSbom)");
    }
}
