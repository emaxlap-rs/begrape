package it.team34.begrape.daemon;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.interfaces.AlertListener;
import it.team34.begrape.types.Alert;

import java.io.PrintStream;

/**
 * Inoltra al canale configurato gli alert ricevuti dalla sottoscrizione (rf-09_03). {@code onAlert} gira nel thread
 * che interroga il nodo; un errore del canale si scrive su stderr, insieme all'alert, e non ferma il demone.
 */
public class NotificationDaemon implements AlertListener {

    private final NotificationChannel channel;
    private final PrintStream errors;

    public NotificationDaemon(NotificationChannel channel, PrintStream errors) {
        this.channel = channel;
        this.errors = errors;
    }

    @Override
    public void onAlert(Alert alert) {
        try {
            channel.send(alert);
        } catch (RuntimeException e) {
            // Anche gli errori imprevisti: su stderr deve restare traccia di ogni alert non inoltrato.
            errors.println(alert + " non inoltrato: " + (e instanceof BeGrapeException ? e.getMessage() : e));
        }
    }
}
