package it.team34.begrape.dominio;

/** Vulnerabilità rilevata dallo scanner (rf-02_05). */
public record Vulnerabilita(String id, String purl, Gravita gravita) {
}
