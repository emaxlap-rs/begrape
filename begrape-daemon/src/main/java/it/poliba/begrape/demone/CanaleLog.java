package it.poliba.begrape.demone;

import it.poliba.begrape.dominio.Alert;

import java.io.PrintStream;

/** Una riga JSON per alert su stdout o su file. */
public class CanaleLog implements CanaleNotifica {

    private final PrintStream uscita;

    public CanaleLog(PrintStream uscita) {
        this.uscita = uscita;
    }

    @Override
    public synchronized void invia(Alert alert) {
        uscita.println(CanaleNotifica.json(alert));
        uscita.flush();
    }
}
