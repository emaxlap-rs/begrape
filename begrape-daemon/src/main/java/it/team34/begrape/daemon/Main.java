package it.team34.begrape.daemon;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.Subscription;
import it.team34.begrape.registry.Web3jRegistryClient;
import it.team34.begrape.service.ReportingService;

import java.io.FileOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.function.Function;

/** {@code java -jar begrape-daemon.jar --config daemon.properties}. */
public final class Main {

    private Main() {
    }

    public static void main(String[] args) throws InterruptedException {
        try {
            DaemonConfiguration c = DaemonConfiguration.read(configPath(args), System.getenv());
            Subscription s = start(c, conf -> new Web3jRegistryClient(conf.nodeUrl(), conf.registryAddress(),
                    Optional.empty(), conf.timeout()), System.out, System.err);
            CountDownLatch end = new CountDownLatch(1);
            Runtime.getRuntime().addShutdownHook(new Thread(() -> {
                s.close();
                end.countDown();
            }));
            end.await();
        } catch (BeGrapeException e) {
            System.err.println("BeGrape demone: " + e.getMessage());
            System.exit(2);
        }
    }

    static Path configPath(String[] args) {
        for (int i = 0; i < args.length - 1; i++) {
            if (args[i].equals("--config")) {
                return Path.of(args[i + 1]);
            }
        }
        throw new BeGrapeException("Manca il parametro --config",
                "avviare con java -jar begrape-daemon.jar --config daemon.properties");
    }

    /** Avvia la sottoscrizione con un client senza credenziali (rnf-31). */
    static Subscription start(DaemonConfiguration c, Function<DaemonConfiguration, RegistryClient> client,
                              PrintStream stdout, PrintStream stderr) {
        NotificationChannel channel = c.channel().equals("webhook")
                ? new WebhookChannel(c.webhookUrl().orElseThrow(), c.webhookTimeout())
                : new LogChannel(c.logFile().map(Main::file).orElse(stdout));
        RegistryClient registry = client.apply(c);
        try {
            if (!registry.isAvailable()) {
                throw new BeGrapeException("Il nodo " + c.nodeUrl() + " non risponde", "avviare Anvil o correggere nodeUrl");
            }
            Subscription s = new ReportingService(registry).subscribe(c.watchedPurls(), new NotificationDaemon(channel, stderr));
            stderr.println("BeGrape demone: in ascolto su " + c.nodeUrl() + " per " + c.watchedPurls().size()
                    + " componenti, canale " + c.channel());
            return () -> {
                s.close();
                close(registry);
            };
        } catch (RuntimeException e) {
            close(registry);
            throw e;
        }
    }

    private static void close(RegistryClient registry) {
        if (registry instanceof AutoCloseable a) {
            try {
                a.close();
            } catch (Exception ignored) {
                // il demone sta terminando: un errore di chiusura non conta
            }
        }
    }

    private static PrintStream file(Path p) {
        try {
            return new PrintStream(new FileOutputStream(p.toFile(), true), true, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new BeGrapeException("Il file di log " + p + " non è scrivibile", "correggere log.file nella configurazione", e);
        }
    }
}
