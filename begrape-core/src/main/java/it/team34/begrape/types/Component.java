package it.team34.begrape.types;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Componente così come registrato (rf-06_01, rf-07_01). Hash in esadecimale minuscolo senza 0x.
 */
public record Component(String purl, String license, String registrant, Instant registeredAt,
                        Optional<String> sbomHash, Optional<String> sbomRef, List<String> dependencies) {
    public Component {
        dependencies = List.copyOf(dependencies);
    }
}
