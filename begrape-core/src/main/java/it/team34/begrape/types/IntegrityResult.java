package it.team34.begrape.types;

import java.time.Instant;
import java.util.Optional;

/** Risultato della verifica di integrità; {@code reason} spiega gli esiti diversi da COMPLIANT. */
public record IntegrityResult(IntegrityOutcome outcome, Optional<Instant> registeredAt,
                              Optional<String> expectedHash, Optional<String> computedHash, String reason) {
}
