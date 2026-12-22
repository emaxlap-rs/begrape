package it.team34.begrape.domain;

import java.util.List;
import java.util.Optional;

/** Data to register a component; SHA-256 hash in hexadecimal, absent for dependencies (rf-06_11). */
public record RegistrationRequest(String purl, String license, Optional<String> sbomHash,
                                  Optional<String> sbomRef, List<String> dependencies) {
    public RegistrationRequest {
        dependencies = List.copyOf(dependencies);
    }

    public static RegistrationRequest dependency(String purl, String license, List<String> dependencies) {
        return new RegistrationRequest(purl, license, Optional.empty(), Optional.empty(), dependencies);
    }
}
