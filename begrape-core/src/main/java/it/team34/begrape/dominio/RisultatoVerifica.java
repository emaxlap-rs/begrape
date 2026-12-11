package it.team34.begrape.dominio;

import java.time.Instant;
import java.util.Optional;

/** Risultato della verifica di integrità; {@code motivo} spiega gli esiti diversi da CONFORME. */
public record RisultatoVerifica(EsitoVerifica esito, Optional<Instant> dataRegistrazione,
                                Optional<String> hashAtteso, Optional<String> hashCalcolato, String motivo) {
}
