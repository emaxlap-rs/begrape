package it.team34.begrape.interfaces;

import it.team34.begrape.types.Alert;

/** Riceve gli alert della sottoscrizione (rf-09_02). */
@FunctionalInterface
public interface AlertListener {
    void onAlert(Alert alert);
}
