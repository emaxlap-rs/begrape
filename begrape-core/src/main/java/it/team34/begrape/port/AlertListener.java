package it.team34.begrape.port;

import it.team34.begrape.domain.Alert;

/** Receives the alerts of the subscription (rf-09_02). */
@FunctionalInterface
public interface AlertListener {
    void onAlert(Alert alert);
}
