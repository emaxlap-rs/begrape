package it.team34.begrape.daemon;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.service.ReportingService;
import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.Alert;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.Severity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Canali e inoltro del demone, con il registro in memoria e un server HTTP locale. */
class DaemonTest {

    private static final String D = "pkg:maven/x/d@1.0.0";
    private static final String C = "pkg:maven/x/c@1.0.0";
    private static final String A = "pkg:maven/x/a@1.0.0";
    private static final Alert ALERT = new Alert(A, D, "CVE-1", Severity.HIGH, 7, "0xabc");

    private final InMemoryRegistryClient registry = registeredChain();
    private final ByteArrayOutputStream err = new ByteArrayOutputStream();
    private final List<String> received = new CopyOnWriteArrayList<>();
    private HttpServer server;

    @TempDir
    Path dir;

    /** Catena A -> C -> D. */
    private static InMemoryRegistryClient registeredChain() {
        var r = new InMemoryRegistryClient().withRole(Role.REGISTRANT, "0xr").withRole(Role.REPORTER, "0xs").asAccount("0xr");
        r.register(RegistrationRequest.dependency(D, "", List.of()));
        r.register(RegistrationRequest.dependency(C, "", List.of(D)));
        r.register(RegistrationRequest.dependency(A, "", List.of(C)));
        return r.asAccount("0xs");
    }

    @BeforeEach
    void startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
    }

    @AfterEach
    void stopServer() {
        server.stop(0);
    }

    /** Risponde con i codici indicati, uno per richiesta; l'ultimo si ripete. */
    private WebhookChannel webhook(String path, int... statuses) {
        server.createContext(path, e -> {
            received.add(e.getRequestHeaders().getFirst("Content-Type") + " "
                    + new String(e.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            e.sendResponseHeaders(statuses[Math.min(received.size(), statuses.length) - 1], -1);
            e.close();
        });
        return webhook(path);
    }

    private WebhookChannel webhook(String path) {
        return new WebhookChannel(URI.create("http://127.0.0.1:" + server.getAddress().getPort() + path), Duration.ofSeconds(2));
    }

    private NotificationDaemon daemon(NotificationChannel channel) {
        return new NotificationDaemon(channel, new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    /** Sottoscrive il demone con un client senza credenziali, poi segnala una vulnerabilità su D. */
    private void reportWhileWatching(Set<String> purls, NotificationChannel channel) {
        try (var s = new ReportingService(registry.view(null)).subscribe(purls, daemon(channel))) {
            registry.report(D, "CVE-2021-44228", Severity.CRITICAL);
        }
    }

    /** Il demone inoltra al canale log una riga JSON per alert osservato, senza credenziali */
    @Test
    @Tag("rf-09_03")
    @Tag("rnf-17")
    @Tag("rnf-31")
    @DisplayName("rf-09_03 rnf-17 rnf-31")
    void logChannel() {
        var out = new ByteArrayOutputStream();
        reportWhileWatching(Set.of(A, C), new LogChannel(new PrintStream(out)));

        Alert first = registry.emittedAlerts().get(1);
        assertThat(out.toString(StandardCharsets.UTF_8).lines()).hasSize(2)
                .first().isEqualTo("{\"affected\":\"" + C + "\",\"origin\":\"" + D + "\",\"vulnerabilityId\":\"CVE-2021-44228\","
                        + "\"severity\":\"critical\",\"block\":" + first.block() + ",\"transaction\":\"" + first.transactionHash() + "\"}");
        assertThat(out.toString(StandardCharsets.UTF_8).lines().toList().get(1)).contains("\"affected\":\"" + A + "\"");
        assertThat(err.toString(StandardCharsets.UTF_8)).isEmpty();
    }

    /** Il canale log scrive su file */
    @Test
    @Tag("rf-09_03")
    @DisplayName("rf-09_03")
    void logChannelOnFile() throws IOException {
        Path log = dir.resolve("alert.jsonl");
        try (var file = new PrintStream(Files.newOutputStream(log))) {
            reportWhileWatching(Set.of(A), new LogChannel(file));
            assertThat(Files.readString(log)).as("scritto subito, senza attendere la chiusura").contains("\"affected\":\"" + A + "\"");
        }
    }

    /** Una scrittura fallita nel log viene segnalata */
    @Test
    @Tag("rf-09_03")
    @DisplayName("rf-09_03")
    void logChannelWriteFailure() {
        var full = new PrintStream(new OutputStream() {
            @Override
            public void write(int b) throws IOException {
                throw new IOException("disco pieno");
            }
        });
        daemon(new LogChannel(full)).onAlert(ALERT);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains("CVE-1").contains("non inoltrato").contains("log.file").contains("Azione:");
    }

    /** Il canale webhook invia un POST JSON con i campi dell'alert e il testo per Slack e Discord */
    @Test
    @Tag("rf-09_03")
    @Tag("rnf-17")
    @DisplayName("rf-09_03 rnf-17")
    void webhookChannel() throws IOException {
        reportWhileWatching(Set.of(A), webhook("/ok", 204));

        assertThat(received).singleElement().asString().startsWith("application/json ");
        var json = new ObjectMapper().readTree(received.getFirst().substring("application/json ".length()));
        String summary = "Vulnerabilità `CVE-2021-44228` (critical) su `" + A + "`, origine `" + D + "`";
        assertThat(json.get("affected").asText()).isEqualTo(A);
        assertThat(json.get("text").asText()).isEqualTo(summary);
        assertThat(json.get("content").asText()).isEqualTo(summary);
        assertThat(err.toString(StandardCharsets.UTF_8)).isEmpty();
    }

    /** Il webhook ritenta su 5xx e 429 fino alla consegna */
    @Test
    @Tag("rf-09_03")
    @DisplayName("rf-09_03")
    void webhookRetries() {
        webhook("/retry", 503, 429, 200).send(ALERT);
        assertThat(received).hasSize(3);
    }

    /** Il webhook non ritenta sugli altri codici */
    @Test
    @Tag("rf-09_03")
    @DisplayName("rf-09_03")
    void webhookDoesNotRetryClientErrors() {
        var channel = webhook("/missing", 404);
        assertThatThrownBy(() -> channel.send(ALERT)).isInstanceOf(BeGrapeException.class).hasMessageContaining("404");
        assertThat(received).hasSize(1);
    }

    /** Esauriti i tentativi, stderr riporta l'alert completo ma non il percorso segreto del webhook */
    @Test
    @Tag("rf-09_03")
    @DisplayName("rf-09_03")
    void webhookFailure() {
        daemon(webhook("/secret-token", 500)).onAlert(ALERT);
        assertThat(received).hasSize(3);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains(A, D, "CVE-1", "HIGH", "0xabc")
                .contains("non inoltrato").contains("500").contains("Azione:").contains("127.0.0.1").doesNotContain("secret-token");
    }

    /** Un webhook irraggiungibile dà un errore con causa e azione */
    @Test
    @Tag("rf-09_03")
    @DisplayName("rf-09_03")
    void webhookUnreachable() {
        var channel = new WebhookChannel(URI.create("http://127.0.0.1:1/x"), Duration.ofSeconds(1));
        assertThatThrownBy(() -> channel.send(ALERT)).isInstanceOf(BeGrapeException.class)
                .hasMessageContaining("non è raggiungibile").hasMessageContaining("Azione:");
    }

    /** Una risposta che non termina non blocca il demone */
    @Test
    @Tag("rf-09_03")
    @DisplayName("rf-09_03")
    @Timeout(10)
    void webhookEndlessBody() {
        server.createContext("/endless", e -> {
            received.add("richiesta");
            e.sendResponseHeaders(200, 0);
            e.getResponseBody().write('x');
            e.getResponseBody().flush();
        });
        webhook("/endless").send(ALERT);
        assertThat(received).hasSize(1);
    }

    /** Un webhook che non risponde entro il timeout non ferma il demone: l'alert successivo viene consegnato */
    @Test
    @Tag("rf-09_03")
    @DisplayName("rf-09_03")
    @Timeout(10)
    void webhookTimeoutDoesNotStopDaemon() {
        String affectedC = "\"affected\":\"" + C + "\"";
        server.createContext("/slow", e -> {
            String body = new String(e.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            received.add(body);
            if (!body.contains(affectedC)) {
                e.sendResponseHeaders(204, -1);
                e.close();
            }
        });
        reportWhileWatching(Set.of(A, C), new WebhookChannel(
                URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/slow"), Duration.ofMillis(500)));

        assertThat(received.getFirst()).contains(affectedC);
        assertThat(received.getLast()).contains("\"affected\":\"" + A + "\"");
        assertThat(err.toString(StandardCharsets.UTF_8).lines()).as("fallisce solo il primo alert").singleElement().asString()
                .contains("affected=" + C).contains("non inoltrato").contains("non è raggiungibile");
    }

    /** Un invio interrotto termina subito e conserva lo stato di interruzione */
    @Test
    @Tag("rf-09_03")
    @DisplayName("rf-09_03")
    void webhookInterrupted() {
        var channel = webhook("/ok", 204);
        Thread.currentThread().interrupt();
        assertThatThrownBy(() -> channel.send(ALERT)).isInstanceOf(BeGrapeException.class).hasMessageContaining("interrotto");
        assertThat(Thread.interrupted()).isTrue();
    }

    /** Un URL di webhook non valido viene rifiutato alla creazione del canale */
    @Test
    void webhookInvalidUrl() {
        for (String url : List.of("ftp://host/x", "hooks.slack.com/x", "https:///x")) {
            assertThatThrownBy(() -> new WebhookChannel(URI.create(url), Duration.ofSeconds(1))).as(url)
                    .isInstanceOf(BeGrapeException.class).hasMessageContaining("webhook.url").hasMessageContaining("Azione:");
        }
    }

    /** Un errore imprevisto del canale non ferma il demone: l'alert successivo viene inoltrato */
    @Test
    @Tag("rf-09_03")
    @DisplayName("rf-09_03")
    void unexpectedErrorDoesNotStopDaemon() {
        List<String> delivered = new CopyOnWriteArrayList<>();
        reportWhileWatching(Set.of(A, C), alert -> {
            if (alert.affected().equals(C)) {
                throw new IllegalStateException("imprevisto");
            }
            delivered.add(alert.affected());
        });
        assertThat(delivered).containsExactly(A);
        assertThat(err.toString(StandardCharsets.UTF_8)).contains(C).contains("IllegalStateException: imprevisto");
    }
}
