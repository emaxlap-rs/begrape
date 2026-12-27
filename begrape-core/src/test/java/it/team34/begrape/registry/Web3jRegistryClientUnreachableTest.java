package it.team34.begrape.registry;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import it.team34.begrape.errors.RegistryUnreachableException;
import it.team34.begrape.testkit.AnvilNode;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Severity;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.web3j.protocol.exceptions.ClientConnectionException;

import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Test del client web3j con un nodo finto che risponde lentamente o con un errore HTTP. Non richiede Anvil. */
class Web3jRegistryClientUnreachableTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(1);
    private static final Duration MAX_WAIT = Duration.ofSeconds(2);
    private static final String ADDRESS = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
    private static final String PURL = "pkg:maven/it.test/d@1.0.0";
    private static final Pattern METHOD = Pattern.compile("\"method\"\\s*:\\s*\"(\\w+)\"");

    /** Metodi RPC a cui il nodo risponde con un byte ogni 200 ms. */
    private final Set<String> slow = ConcurrentHashMap.newKeySet();
    /** Metodi RPC a cui il nodo risponde con HTTP 503. */
    private final Set<String> failing = ConcurrentHashMap.newKeySet();

    private HttpServer server;
    private ExecutorService threads;
    private Web3jRegistryClient client;

    @BeforeEach
    void start() throws IOException {
        threads = Executors.newCachedThreadPool();
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setExecutor(threads);
        server.createContext("/", this::answer);
        server.start();
        client = new Web3jRegistryClient("http://127.0.0.1:" + server.getAddress().getPort(), ADDRESS,
                Optional.of(AnvilNode.account(1)), TIMEOUT);
    }

    @AfterEach
    void stop() {
        client.close();
        server.stop(0);
        threads.shutdownNow();
    }

    private void answer(HttpExchange exchange) throws IOException {
        try (exchange) {
            Matcher m = METHOD.matcher(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            String method = m.find() ? m.group(1) : "";
            if (failing.contains(method)) {
                exchange.sendResponseHeaders(503, -1);
                return;
            }
            // 0x7a69 = 31337, il chainId di Anvil; come risposta agli altri metodi è un numero qualunque
            byte[] body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":\"0x7a69\"}".getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            if (!slow.contains(method)) {
                exchange.getResponseBody().write(body);
                return;
            }
            for (byte b : body) {
                exchange.getResponseBody().write(b);
                exchange.getResponseBody().flush();
                Thread.sleep(200);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static Duration elapsed(Runnable action) {
        long start = System.nanoTime();
        action.run();
        return Duration.ofNanos(System.nanoTime() - start);
    }

    private static void assertUnreachable(ThrowingCallable operation) {
        assertThatThrownBy(operation).isInstanceOf(RegistryUnreachableException.class).hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rnf-06")
    @DisplayName("rnf-06 una risposta a piccoli pezzi non prolunga l'attesa della verifica della rete")
    void slowNetworkCheck() {
        slow.add("eth_chainId");
        assertThat(elapsed(() -> assertThat(client.isAvailable()).isFalse())).isLessThan(MAX_WAIT);
    }

    @Test
    @Tag("rnf-06")
    @DisplayName("rnf-06 una risposta a piccoli pezzi non prolunga l'attesa di una lettura")
    void slowRead() {
        slow.add("eth_call");
        assertThat(client.isAvailable()).isTrue();
        assertThat(elapsed(() -> assertUnreachable(() -> client.component(PURL)))).isLessThan(MAX_WAIT);
    }

    @Test
    @Tag("rf-04_04")
    @Tag("rnf-16")
    @DisplayName("rf-04_04 rnf-16 un errore HTTP del nodo in lettura indica il registro irraggiungibile")
    void httpErrorOnReads() {
        failing.addAll(Set.of("eth_call", "eth_blockNumber"));
        assertThat(client.isAvailable()).isTrue();
        assertThatThrownBy(() -> client.component(PURL))
                .isInstanceOf(RegistryUnreachableException.class)
                .hasMessageContaining("Azione:")
                .hasCauseInstanceOf(ClientConnectionException.class);
        assertUnreachable(client::componentCount);
    }

    @Test
    @Tag("rf-04_04")
    @Tag("rnf-16")
    @DisplayName("rf-04_04 rnf-16 un errore HTTP del nodo nella stima o nell'invio indica il registro irraggiungibile")
    void httpErrorOnWrites() {
        failing.add("eth_estimateGas");
        assertUnreachable(() -> client.report(PURL, "CVE-2021-44228", Severity.HIGH));
        assertUnreachable(() -> client.registerBatch(List.of(RegistrationRequest.dependency(PURL, "MIT", List.of()))));

        failing.clear();
        failing.add("eth_sendRawTransaction");
        assertUnreachable(() -> client.report(PURL, "CVE-2021-44228", Severity.HIGH));
        assertUnreachable(() -> client.registerBatch(List.of(RegistrationRequest.dependency(PURL, "MIT", List.of()))));
    }
}
