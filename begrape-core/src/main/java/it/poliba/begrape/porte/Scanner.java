package it.poliba.begrape.porte;

import it.poliba.begrape.dominio.DocumentoSbom;
import it.poliba.begrape.dominio.Vulnerabilita;

import java.util.List;
import java.util.Optional;

/** Scanner di vulnerabilità esterno (rnf-22). */
public interface Scanner {

    boolean disponibile();

    String versione();

    /** Data di costruzione della base dati delle vulnerabilità, se nota (rnf-11). */
    Optional<String> dataBaseDati();

    List<Vulnerabilita> analizza(DocumentoSbom sbom);
}
