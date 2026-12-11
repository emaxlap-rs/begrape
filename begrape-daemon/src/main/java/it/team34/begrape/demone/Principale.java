package it.team34.begrape.demone;

import it.team34.begrape.dominio.Purl;
import it.team34.begrape.errori.BeGrapeException;
import it.team34.begrape.porte.ClientRegistro;
import it.team34.begrape.porte.Sottoscrizione;
import it.team34.begrape.registro.ClientRegistroWeb3j;

import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.function.Function;
import java.util.stream.Collectors;

/** {@code java -jar begrape-daemon.jar --config demone.properties}. */
public final class Principale {

    private Principale() {
    }

    public static void main(String[] args) throws InterruptedException {
        try {
            ConfigurazioneDemone c = ConfigurazioneDemone.leggi(percorsoConfig(args), System.getenv());
            Sottoscrizione s = avvia(c, conf -> new ClientRegistroWeb3j(conf.urlNodo(), conf.indirizzoRegistro(),
                    Optional.empty(), conf.timeout()), System.out, System.err);
            CountDownLatch fine = new CountDownLatch(1);
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                s.close();
                fine.countDown();
            }));
            fine.await();
        } catch (BeGrapeException e) {
            System.err.println("BeGrape demone: " + e.getMessage());
            System.exit(2);
        }
    }

    static Path percorsoConfig(String[] args) {
        for (int i = 0; i < args.length - 1; i++) {
            if (args[i].equals("--config")) {
                return Path.of(args[i + 1]);
            }
        }
        throw new BeGrapeException("Manca il parametro --config", "avviare con java -jar begrape-daemon.jar --config demone.properties");
    }

    /** Avvia la sottoscrizione con un client senza credenziali (rnf-31). */
    public static Sottoscrizione avvia(ConfigurazioneDemone c, Function<ConfigurazioneDemone, ClientRegistro> client,
                                       PrintStream stdout, PrintStream stderr) {
        ClientRegistro registro = client.apply(c);
        if (!registro.disponibile()) {
            throw new BeGrapeException("Il nodo " + c.urlNodo() + " non risponde", "avviare Anvil o correggere urlNodo");
        }
        CanaleNotifica canale = c.canale().equals("webhook") ? new CanaleWebhook(c.webhook().orElseThrow(), c.timeout())
                : new CanaleLog(c.fileLog().map(Principale::file).orElse(stdout));
        var purl = c.purlOsservati().stream().map(Purl::canonico).collect(Collectors.toSet());
        Sottoscrizione s = registro.sottoscrivi(purl, new DemoneNotifica(canale, stderr));
        stderr.println("BeGrape demone: in ascolto su " + c.urlNodo() + " per " + purl.size() + " componenti, canale " + c.canale());
        return () -> {
            s.close();
            if (registro instanceof AutoCloseable a) {
                try {
                    a.close();
                } catch (Exception ignorata) {
                    // chiusura best effort
                }
            }
        };
    }

    private static PrintStream file(Path p) {
        try {
            return new PrintStream(new FileOutputStream(p.toFile(), true), true, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new BeGrapeException("Il file di log " + p + " non è scrivibile", "correggere log.file nella configurazione");
        }
    }
}
