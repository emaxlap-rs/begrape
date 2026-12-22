package it.team34.begrape.interfaces;

import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.Vulnerability;

import java.util.List;
import java.util.Optional;

/** Scanner di vulnerabilità esterno (rnf-22). */
public interface Scanner {

    boolean isAvailable();

    String version();

    /** Data di build del database delle vulnerabilità, se nota (rnf-11). */
    Optional<String> databaseDate();

    List<Vulnerability> scan(SbomDocument sbom);
}
