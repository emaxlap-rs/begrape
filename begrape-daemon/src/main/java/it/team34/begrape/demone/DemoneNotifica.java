package it.team34.begrape.demone;

import it.team34.begrape.dominio.Alert;
import it.team34.begrape.errori.BeGrapeException;
import it.team34.begrape.porte.AscoltatoreAlert;

import java.io.PrintStream;

/**
 * Inoltra al canale configurato gli alert ricevuti dalla sottoscrizione (rf-09_03). {@code suAlert} gira nel thread
 * di polling di web3j; un errore del canale si scrive su stderr e non ferma il demone.
 */
public class DemoneNotifica implements AscoltatoreAlert {

    private final CanaleNotifica canale;
    private final PrintStream errori;

    public DemoneNotifica(CanaleNotifica canale, PrintStream errori) {
        this.canale = canale;
        this.errori = errori;
    }

    @Override
    public void suAlert(Alert alert) {
        try {
            canale.invia(alert);
        } catch (BeGrapeException e) {
            errori.println("Alert su " + alert.colpito() + " non inoltrato: " + e.getMessage());
        }
    }
}
