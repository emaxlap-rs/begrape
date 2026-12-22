package it.team34.begrape.port;

import it.team34.begrape.domain.SbomDocument;
import it.team34.begrape.domain.Vulnerability;

import java.util.List;
import java.util.Optional;

/** External vulnerability scanner (rnf-22). */
public interface Scanner {

    boolean isAvailable();

    String version();

    /** Build date of the vulnerability database, if known (rnf-11). */
    Optional<String> databaseDate();

    List<Vulnerability> scan(SbomDocument sbom);
}
