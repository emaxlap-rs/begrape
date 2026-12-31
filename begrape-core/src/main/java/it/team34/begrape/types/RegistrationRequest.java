package it.team34.begrape.types;

import java.util.List;
import java.util.Optional;

/** Dati per registrare un componente; hash SHA-256 in esadecimale, assente per le dipendenze (rf-06_11). */
public record RegistrationRequest(String purl, String license, Optional<String> sbomHash,
                                  Optional<String> sbomRef, List<String> dependencies) {
    public RegistrationRequest {
        dependencies = List.copyOf(dependencies);
    }

    public static RegistrationRequest dependency(String purl, String license, List<String> dependencies) {
        return new RegistrationRequest(purl, license, Optional.empty(), Optional.empty(), dependencies);
    }
}
