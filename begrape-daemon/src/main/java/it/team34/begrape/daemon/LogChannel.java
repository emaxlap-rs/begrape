package it.team34.begrape.daemon;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.types.Alert;

import java.io.PrintStream;

/** Una riga JSON per alert su stdout o su file. */
public class LogChannel implements NotificationChannel {

    private final PrintStream output;

    public LogChannel(PrintStream output) {
        this.output = output;
    }

    @Override
    public synchronized void send(Alert alert) {
        output.println(NotificationChannel.json(NotificationChannel.fields(alert)));
        // PrintStream non lancia eccezioni: checkError() svuota il buffer e rivela le scritture fallite.
        // shortcut: dopo il primo errore resta true fino al riavvio, usare un Writer se serve riprendersi da soli
        if (output.checkError()) {
            throw new BeGrapeException("La scrittura dell'alert nel log non è riuscita",
                    "controllare lo spazio su disco e log.file, poi riavviare il demone");
        }
    }
}
