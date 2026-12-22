package it.team34.begrape.domain;

import java.time.Instant;
import java.util.Optional;

/** Result of the integrity verification; {@code reason} explains outcomes other than COMPLIANT. */
public record IntegrityResult(IntegrityOutcome outcome, Optional<Instant> registeredAt,
                              Optional<String> expectedHash, Optional<String> computedHash, String reason) {
}
