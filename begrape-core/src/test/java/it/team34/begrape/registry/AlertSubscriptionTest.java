package it.team34.begrape.registry;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.testkit.AnvilNode;
import it.team34.begrape.types.Alert;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.Severity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.web3j.crypto.Credentials;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Handler;
import java.util.logging.LogRecord;
import java.util.logging.Logger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/**
 * Sottoscrizione agli alert quando il nodo smette di rispondere o riparte con una blockchain nuova. Il client osservato passa
 * da un proxy locale, che può rispondere 503 (a tutto o solo a {@code eth_getLogs}), dare una risposta senza risultato oppure
 * inoltrare le richieste a un altro nodo Anvil.
 */
class AlertSubscriptionTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(10);
    private static final Credentials ADMIN = AnvilNode.account(0);
    private static final String PURL = "pkg:maven/it.test/d@1.0.0";
    private static final String NULL_RESULT = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":null}";

    private final HttpClient http = HttpClient.newHttpClient();
    private final List<String> received = new CopyOnWriteArrayList<>();
    private final List<String> messages = new CopyOnWriteArrayList<>();
    private final AtomicInteger answered = new AtomicInteger();
    private final AtomicInteger refused = new AtomicInteger();
    private final Logger logger = Logger.getLogger(Web3jRegistryClient.class.getName());
    private final Handler handler = new Handler() {
        @Override
        public void publish(LogRecord r) {
            messages.add(r.getMessage());
        }

        @Override
        public void flush() {
            // niente da svuotare
        }

        @Override
        public void close() {
            // niente da chiudere
        }
    };

    private volatile String target;
    private volatile boolean down;
    /** Risposta del proxy alle sole {@code eth_getLogs}: null le inoltra al nodo, una stringa vuota vale 503. */
    private volatile String logsAnswer;
    private ExecutorService threads;
    private HttpServer proxy;
    private AnvilNode node;

    @BeforeEach
    void start() throws IOException {
        node = AnvilNode.startLocal();
        target = node.url();
        threads = Executors.newCachedThreadPool();
        proxy = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        proxy.setExecutor(threads);
        proxy.createContext("/", this::forward);
        proxy.start();
        logger.addHandler(handler);
    }

    @AfterEach
    void stop() {
        logger.removeHandler(handler);
        if (proxy != null) {
            proxy.stop(0);
            threads.shutdownNow();
        }
        if (node != null) {
            node.close();
        }
    }

    private void forward(HttpExchange exchange) throws IOException {
        try (exchange) {
            byte[] request = exchange.getRequestBody().readAllBytes();
            if (down) {
                refused.incrementAndGet();
                exchange.sendResponseHeaders(503, -1);
                return;
            }
            String answer = logsAnswer;
            if (answer != null && new String(request, StandardCharsets.UTF_8).contains("eth_getLogs")) {
                byte[] body = answer.getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(body.length == 0 ? 503 : 200, body.length == 0 ? -1 : body.length);
                exchange.getResponseBody().write(body);
                return;
            }
            var response = http.send(HttpRequest.newBuilder(URI.create(target)).header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(request)).build(), HttpResponse.BodyHandlers.ofByteArray());
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(response.statusCode(), response.body().length);
            exchange.getResponseBody().write(response.body());
            answered.incrementAndGet();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private Web3jRegistryClient observer(String address) {
        return new Web3jRegistryClient("http://127.0.0.1:" + proxy.getAddress().getPort(), address, Optional.empty(), TIMEOUT);
    }

    /** Client diretto, che non passa dal proxy: lavora anche mentre il nodo è irraggiungibile per il client osservato. */
    private static Web3jRegistryClient direct(AnvilNode node, String address) {
        return new Web3jRegistryClient(node.url(), address, Optional.of(ADMIN), TIMEOUT);
    }

    /** Distribuisce il registro e registra {@link #PURL}. */
    private static String prepareRegistry(AnvilNode node) {
        String address = Web3jRegistryClient.deploy(node.url(), ADMIN, TIMEOUT);
        try (var c = direct(node, address)) {
            c.grantRole(Role.REGISTRANT, ADMIN.getAddress());
            c.grantRole(Role.REPORTER, ADMIN.getAddress());
            c.register(RegistrationRequest.dependency(PURL, "MIT", List.of()));
        }
        return address;
    }

    /** Aggiunge un blocco per ogni componente registrato. */
    private static void addBlocks(Web3jRegistryClient c, int count) {
        for (int i = 0; i < count; i++) {
            c.register(RegistrationRequest.dependency("pkg:maven/it.test/altro@" + i, "MIT", List.of()));
        }
    }

    private void add(Alert alert) {
        received.add(alert.vulnerabilityId());
    }

    /** Aspetta che il proxy abbia rifiutato o servito altre richieste del client osservato. */
    private static void awaitMore(AtomicInteger counter) {
        int start = counter.get();
        await().atMost(Duration.ofSeconds(15)).until(() -> counter.get() >= start + 4);
    }

    private long messagesWith(String text) {
        return messages.stream().filter(m -> m.contains(text)).count();
    }

    @Test
    @Tag("rf-09_01")
    @Tag("rnf-16")
    @DisplayName("rf-09_01 rnf-16 insieme vuoto o indirizzo senza contratto: la sottoscrizione è rifiutata con causa e azione")
    void invalidSubscriptions() {
        String empty = "0x" + "1".repeat(40);
        try (var c = observer(empty)) {
            assertThatThrownBy(() -> c.subscribe(Set.of(), this::add)).isInstanceOf(BeGrapeException.class)
                    .hasMessageContaining("Nessun componente").hasMessageContaining("Azione:");
            assertThatThrownBy(() -> c.subscribe(Set.of(PURL), this::add)).isInstanceOf(BeGrapeException.class)
                    .hasMessageContaining(empty).hasMessageContaining("nessun contratto").hasMessageContaining("Azione:");
        }
    }

    @Test
    @Tag("rf-09_01")
    @DisplayName("rf-09_01 un alert emesso mentre il nodo non risponde arriva quando torna, una volta sola")
    void alertDuringOutage() {
        String address = prepareRegistry(node);
        try (var direct = direct(node, address); var c = observer(address); var s = c.subscribe(Set.of(PURL), this::add)) {
            down = true;
            awaitMore(refused);
            direct.report(PURL, "CVE-2026-0001", Severity.HIGH);
            awaitMore(refused);
            assertThat(received).isEmpty();
            down = false;
            await().atMost(Duration.ofSeconds(15)).until(() -> !received.isEmpty());
            direct.report(PURL, "CVE-2026-0002", Severity.LOW);
            await().atMost(Duration.ofSeconds(15)).until(() -> received.size() >= 2);
            awaitMore(answered);
        }
        assertThat(received).containsExactly("CVE-2026-0001", "CVE-2026-0002");
        assertThat(messagesWith("Ricezione degli alert sospesa")).as("un solo avviso per tutta l'interruzione").isEqualTo(1);
        assertThat(messagesWith("risponde di nuovo")).isEqualTo(1);
    }

    @Test
    @Tag("rf-09_01")
    @DisplayName("rf-09_01 se fallisce solo la lettura dei log l'alert non va perso: arriva alla lettura successiva, una volta sola")
    void alertWhenOnlyLogsFail() {
        String address = prepareRegistry(node);
        try (var direct = direct(node, address); var c = observer(address); var s = c.subscribe(Set.of(PURL), this::add)) {
            int failures = 0;
            for (String answer : List.of("", NULL_RESULT)) {
                int expected = ++failures;
                logsAnswer = answer;
                direct.report(PURL, "CVE-2026-001" + expected, Severity.HIGH);
                await().atMost(Duration.ofSeconds(15)).until(() -> messagesWith("Ricezione degli alert sospesa") == expected);
                assertThat(received).hasSize(expected - 1);
                logsAnswer = null;
                await().atMost(Duration.ofSeconds(15)).until(() -> received.size() >= expected);
            }
            awaitMore(answered);
        }
        assertThat(received).containsExactly("CVE-2026-0011", "CVE-2026-0012");
        assertThat(messages).as("la causa è comprensibile").noneMatch(m -> m.contains("NullPointerException"));
    }

    @Test
    @Tag("rf-09_01")
    @DisplayName("rf-09_01 dopo un riavvio del nodo e un nuovo deploy gli alert arrivano, anche se la nuova blockchain è già più lunga")
    void alertsAfterRestart() {
        for (int blocksAfterAlert : new int[]{0, 8}) {
            received.clear();
            messages.clear();
            down = false;
            try (AnvilNode restarted = AnvilNode.startLocal(); AnvilNode first = AnvilNode.startLocal()) {
                target = first.url();
                String address = prepareRegistry(first);
                try (var before = direct(first, address)) {
                    addBlocks(before, 4);
                }
                try (var c = observer(address); var s = c.subscribe(Set.of(PURL), this::add)) {
                    down = true;
                    awaitMore(refused);
                    // stesso account e stesso nonce: il registro torna allo stesso indirizzo
                    assertThat(prepareRegistry(restarted)).isEqualTo(address);
                    try (var after = direct(restarted, address)) {
                        after.report(PURL, "CVE-2026-0003", Severity.HIGH);
                        addBlocks(after, blocksAfterAlert);
                        target = restarted.url();
                        down = false;
                        await().atMost(Duration.ofSeconds(15)).until(() -> !received.isEmpty());
                        after.report(PURL, "CVE-2026-0004", Severity.LOW);
                    }
                    await().atMost(Duration.ofSeconds(15)).until(() -> received.size() >= 2);
                    awaitMore(answered);
                }
                assertThat(received).as("blocchi dopo l'alert: " + blocksAfterAlert)
                        .containsExactly("CVE-2026-0003", "CVE-2026-0004");
                assertThat(messagesWith("ripartita da zero")).isEqualTo(1);
            }
        }
    }
}
