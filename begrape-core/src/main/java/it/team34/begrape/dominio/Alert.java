package it.team34.begrape.dominio;

/** Alert consegnato ai sottoscrittori (rf-08_04, rf-09_02). */
public record Alert(String colpito, String origine, String idVulnerabilita, Gravita gravita,
                    long blocco, String hashTransazione) {
}
