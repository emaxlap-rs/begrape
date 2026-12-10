package it.poliba.begrape.porte;

import it.poliba.begrape.dominio.Alert;

/** Riceve gli alert della sottoscrizione (rf-09_02). */
@FunctionalInterface
public interface AscoltatoreAlert {
    void suAlert(Alert alert);
}
