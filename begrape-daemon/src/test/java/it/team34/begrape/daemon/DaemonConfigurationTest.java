package it.team34.begrape.daemon;

import com.sun.net.httpserver.HttpServer;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Configurazione e avvio del demone, con il registro in memoria. */
class DaemonConfigurationTest {

    private static final String D = "pkg:maven/x/d@1.0.0";
    private static final String A = "pkg:maven/x/a@1.0.0";
    private static final String FILE_ADDRESS = "0x" + "1".repeat(40);
    private static final String ENVIRONMENT_ADDRESS = "0x" + "2".repeat(40);

    private final InMemoryRegistryClient registry = registeredPair();
    private final ByteArrayOutputStream out = new ByteArrayOutputStream();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();

    /** Registro in memoria che ricorda se è stato chiuso, come il client web3j. */
    private static final class CloseableRegistry extends InMemoryRegistryClient implements AutoCloseable {
        private boolean closed;

        @Override
        public void close() {
            closed = true;
        }
    }

    @TempDir
    Path dir;

    /** A dipende da D; l'account attivo può segnalare. */
    private static InMemoryRegistryClient registeredPair() {
        var r = new InMemoryRegistryClient().withRole(Role.REGISTRANT, "0xr").withRole(Role.REPORTER, "0xs").asAccount("0xr");
        r.register(RegistrationRequest.dependency(D, "", List.of()));
        r.register(RegistrationRequest.dependency(A, "", List.of(D)));
        return r.asAccount("0xs");
    }

    private DaemonConfiguration read(String text, Map<String, String> environment) throws IOException {
        Path file = dir.resolve("daemon.properties");
        Files.writeString(file, text);
        return DaemonConfiguration.read(file, environment);
    }

    private DaemonConfiguration read(String text) throws IOException {
        return read(text, Map.of());
    }

    /** Avvia il demone con un client senza credenziali, poi segnala una vulnerabilità su D. */
    private void reportWhileRunning(DaemonConfiguration c) {
        try (var s = Main.start(c, conf -> registry.view(null), new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8))) {
            registry.report(D, "CVE-2021-44228", Severity.CRITICAL);
        }
    }

    @Test
    @DisplayName("Senza URL del nodo e indirizzo del registro si usano i valori predefiniti")
    void defaults() throws IOException {
        var c = read("purl.watched=" + A + ", " + D + "\n");
        assertThat(c.nodeUrl()).isEqualTo("http://127.0.0.1:8545");
        assertThat(c.registryAddress()).isEqualTo("0x5FbDB2315678afecb367f032d93F642f64180aa3");
        assertThat(c.watchedPurls()).containsExactly(A, D);
        assertThat(c.channel()).isEqualTo("log");
        assertThat(c.webhookUrl()).isEmpty();
        assertThat(c.logFile()).isEmpty();
        assertThat(c.timeout()).isEqualTo(Duration.ofSeconds(30));
        assertThat(c.webhookTimeout()).isEqualTo(Duration.ofSeconds(5));
    }

    @Test
    @DisplayName("Il file prevale sulle variabili d'ambiente, che prevalgono sui predefiniti; una variabile vuota non conta")
    void precedence() throws IOException {
        var environment = Map.of("BEGRAPE_NODE_URL", "http://anvil:8545", "BEGRAPE_REGISTRY_ADDRESS", ENVIRONMENT_ADDRESS);
        var fromEnvironment = read("purl.watched=" + A + "\n", environment);
        assertThat(fromEnvironment.nodeUrl()).isEqualTo("http://anvil:8545");
        assertThat(fromEnvironment.registryAddress()).isEqualTo(ENVIRONMENT_ADDRESS);
        var fromFile = read("purl.watched=" + A + "\nnodeUrl=http://n:1\nregistryAddress=" + FILE_ADDRESS + "\n", environment);
        assertThat(fromFile.nodeUrl()).isEqualTo("http://n:1");
        assertThat(fromFile.registryAddress()).isEqualTo(FILE_ADDRESS);
        assertThat(read("purl.watched=" + A + "\n", Map.of("BEGRAPE_NODE_URL", "")).nodeUrl()).isEqualTo("http://127.0.0.1:8545");
    }

    @Test
    @Tag("rnf-31")
    @DisplayName("rnf-31 Il demone si rifiuta di partire se la configurazione contiene una chiave")
    void rejectsKeys() {
        for (String line : List.of("privateKey=abc", "chiavePrivata=abc", "other=0x" + "4d".repeat(32), "other=" + "4d".repeat(32))) {
            assertThatThrownBy(() -> read("purl.watched=" + A + "\n" + line + "\n")).as(line)
                    .isInstanceOf(BeGrapeException.class).hasMessageContaining(line.substring(0, line.indexOf('=')))
                    .hasMessageContaining("chiave privata").hasMessageContaining("Azione:").hasMessageNotContaining("4d4d");
        }
    }

    @Test
    @Tag("rnf-16")
    @DisplayName("rnf-16 Ogni errore di configurazione riporta causa e azione")
    void configurationErrors() {
        Map<String, String> errors = Map.of(
                "", "purl.watched",
                "purl.watched=" + A + "\nchannel=sms\n", "sms",
                "purl.watched=" + A + "\nchannel=webhook\n", "webhook.url",
                "purl.watched=" + A + "\nchannel=webhook\nwebhook.url=https://h/con spazio\n", "webhook.url",
                "purl.watched=" + A + "\nregistryAddress=0x123\n", "registryAddress",
                "purl.watched=" + A + "\ntimeoutSeconds=molti\n", "timeoutSeconds",
                "purl.watched=" + A + "\ntimeoutSeconds=0\n", "timeoutSeconds",
                "purl.watched=" + A + "\nwebhook.timeoutSeconds=-1\n", "webhook.timeoutSeconds");
        errors.forEach((text, cause) -> assertThatThrownBy(() -> read(text)).as(text)
                .isInstanceOf(BeGrapeException.class).hasMessageContaining(cause).hasMessageContaining("Azione:"));
        assertThatThrownBy(() -> DaemonConfiguration.read(dir.resolve("missing"), Map.of()))
                .isInstanceOf(BeGrapeException.class).hasMessageContaining("--config");
    }

    @Test
    @Tag("rnf-10")
    @Tag("rnf-16")
    @DisplayName("rnf-10 rnf-16 Un indirizzo del registro non valido, da file o da ambiente, non compare nel messaggio")
    void invalidAddressIsNotShown() {
        String truncatedKey = "0x" + "4d".repeat(31);
        String purls = "purl.watched=" + A + "\n";
        assertThatThrownBy(() -> read(purls + "registryAddress=" + truncatedKey + "\n"))
                .isInstanceOf(BeGrapeException.class).hasMessageContaining("Azione:").hasMessageNotContaining("4d4d");
        assertThatThrownBy(() -> read(purls, Map.of("BEGRAPE_REGISTRY_ADDRESS", "0x" + "4d".repeat(32))))
                .isInstanceOf(BeGrapeException.class).hasMessageContaining("Azione:").hasMessageNotContaining("4d4d");
    }

    @Test
    @DisplayName("Il percorso della configurazione si indica con --config")
    void configPath() {
        assertThat(Main.configPath(new String[]{"--config", "x.properties"})).isEqualTo(Path.of("x.properties"));
        assertThatThrownBy(() -> Main.configPath(new String[]{})).hasMessageContaining("--config").hasMessageContaining("Azione:");
        assertThatThrownBy(() -> Main.configPath(new String[]{"--config"})).hasMessageContaining("--config");
    }

    @Test
    @Tag("rnf-31")
    @DisplayName("rnf-31 La configurazione di esempio è valida e non contiene chiavi")
    void exampleConfiguration() {
        var c = DaemonConfiguration.read(Path.of("daemon.properties"), Map.of());
        assertThat(c.watchedPurls()).hasSize(1);
        assertThat(c.channel()).isEqualTo("log");
    }

    @Test
    @Tag("rf-09_01")
    @Tag("rnf-31")
    @DisplayName("rf-09_01 rnf-31 Il demone avviato riceve gli alert dei componenti osservati, senza credenziali")
    void startWithLogChannel() throws IOException {
        reportWhileRunning(read("purl.watched=" + A + "\n"));
        assertThat(out.toString(StandardCharsets.UTF_8).lines()).singleElement().asString().contains("\"affected\":\"" + A + "\"");
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("in ascolto").contains("1 componenti").contains("canale log");
    }

    @Test
    @DisplayName("Con log.file gli alert si aggiungono al file; un file non scrivibile dà causa e azione")
    void startWithLogFile() throws IOException {
        Path log = dir.resolve("alert.jsonl");
        Files.writeString(log, "riga precedente\n");
        reportWhileRunning(read("purl.watched=" + A + "\nlog.file=" + log + "\n"));
        assertThat(Files.readString(log).lines()).hasSize(2).first().isEqualTo("riga precedente");
        assertThat(out.size()).isZero();
        var notWritable = read("purl.watched=" + A + "\nlog.file=" + dir + "/no/x\n");
        assertThatThrownBy(() -> reportWhileRunning(notWritable))
                .isInstanceOf(BeGrapeException.class).hasMessageContaining("log.file").hasMessageContaining("Azione:");
    }

    @Test
    @DisplayName("Con channel=webhook gli alert vanno all'URL configurato")
    void startWithWebhook() throws IOException {
        List<String> received = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/ok", e -> {
            received.add(new String(e.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            e.sendResponseHeaders(204, -1);
            e.close();
        });
        server.start();
        try {
            reportWhileRunning(read("purl.watched=" + A + "\nchannel=webhook\nwebhook.url=http://127.0.0.1:"
                    + server.getAddress().getPort() + "/ok\n"));
        } finally {
            server.stop(0);
        }
        assertThat(received).singleElement().asString().contains("\"affected\":\"" + A + "\"");
        assertThat(out.size()).isZero();
    }

    @Test
    @DisplayName("Un webhook che non risponde trattiene l'alert per webhook.timeoutSeconds a tentativo, non per timeoutSeconds")
    @Timeout(15)
    void webhookTimeoutIsSeparate() throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/slow", e -> { /* nessuna risposta */ });
        server.start();
        try {
            reportWhileRunning(read("purl.watched=" + A + "\nchannel=webhook\nwebhook.timeoutSeconds=1\ntimeoutSeconds=30\nwebhook.url="
                    + "http://127.0.0.1:" + server.getAddress().getPort() + "/slow\n"));
        } finally {
            server.stop(0);
        }
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("affected=" + A).contains("non inoltrato").contains("non è raggiungibile");
    }

    @Test
    @Tag("rnf-16")
    @DisplayName("rnf-16 Nodo irraggiungibile o purl non valido all'avvio: errore con causa e azione")
    void startErrors() throws IOException {
        var c = read("purl.watched=" + A + "\n");
        assertThatThrownBy(() -> Main.start(c, conf -> new InMemoryRegistryClient().unreachable(), System.out, System.err))
                .isInstanceOf(BeGrapeException.class).hasMessageContaining("non risponde").hasMessageContaining("Azione:");
        var invalidPurl = read("purl.watched=non-un-purl\n");
        assertThatThrownBy(() -> reportWhileRunning(invalidPurl))
                .isInstanceOf(BeGrapeException.class).hasMessageContaining("non-un-purl").hasMessageContaining("Azione:");
    }

    @Test
    @DisplayName("Il client del registro si chiude quando il demone si ferma e quando l'avvio fallisce")
    void closesRegistryClient() throws IOException {
        var c = read("purl.watched=" + A + "\n");
        var stderr = new PrintStream(err, true, StandardCharsets.UTF_8);
        var running = new CloseableRegistry();
        try (var s = Main.start(c, conf -> running, System.out, stderr)) {
            assertThat(running.closed).isFalse();
        }
        assertThat(running.closed).isTrue();
        var failing = new CloseableRegistry();
        failing.unreachable();
        assertThatThrownBy(() -> Main.start(c, conf -> failing, System.out, stderr)).isInstanceOf(BeGrapeException.class);
        assertThat(failing.closed).isTrue();
    }
}
