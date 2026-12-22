package it.team34.begrape.domain;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Component as registered (rf-06_01, rf-07_01). Hash in lowercase hexadecimal without 0x.
 */
public record Component(String purl, String license, String registrant, Instant registeredAt,
                        Optional<String> sbomHash, Optional<String> sbomRef, List<String> dependencies) {
    public Component {
        dependencies = List.copyOf(dependencies);
    }
}
