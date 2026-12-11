package it.team34.begrape.porte;

import it.team34.begrape.dominio.Alert;

/** Riceve gli alert della sottoscrizione (rf-09_02). */
@FunctionalInterface
public interface AscoltatoreAlert {
    void suAlert(Alert alert);
}
