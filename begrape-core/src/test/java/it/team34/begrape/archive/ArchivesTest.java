package it.team34.begrape.archive;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import it.team34.begrape.errors.ArchiveUnreachableException;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.sbom.Sha256;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ArchivesTest {

    @TempDir
    Path dir;
    HttpServer server;
    /** Parametri dell'ultima chiamata ad /api/v0/add, scritti dal thread del server. */
    volatile String addQuery;

    /** Imita /api/v0/add e /api/v0/cat di Kubo; il "CID" deriva dallo SHA-256 del file nel corpo multipart. */
    private URI fakeKubo(int delayMs) throws IOException {
        Map<String, byte[]> files = new HashMap<>();
        URI api = startServer();
        server.createContext("/api/v0/add", e -> {
            if (rejectNonPost(e)) {
                return;
            }
            addQuery = e.getRequestURI().getQuery();
            byte[] body = e.getRequestBody().readAllBytes();
            String text = new String(body, StandardCharsets.ISO_8859_1);
            int start = text.indexOf("\r\n\r\n") + 4;
            int end = text.lastIndexOf("\r\n--");
            byte[] file = Arrays.copyOfRange(body, start, end);
            String cid = "bafy" + Sha256.sha256(file).substring(0, 20);
            files.put(cid, file);
            respond(e, 200, ("{\"Name\":\"bom.json\",\"Hash\":\"" + cid + "\"}").getBytes());
        });
        server.createContext("/api/v0/cat", e -> {
            if (rejectNonPost(e)) {
                return;
            }
            pause(delayMs);
            String cid = e.getRequestURI().getQuery().substring(4);
            byte[] file = files.get(cid);
            if (file == null) {
                respond(e, 500, "{\"Message\":\"not found\"}".getBytes());
            } else {
                respond(e, 200, file);
            }
        });
        return api;
    }

    private URI startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.start();
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    /** Come Kubo, che accetta solo POST e risponde 405 agli altri metodi. */
    private static boolean rejectNonPost(HttpExchange e) throws IOException {
        if (e.getRequestMethod().equals("POST")) {
            return false;
        }
        e.sendResponseHeaders(405, -1);
        e.close();
        return true;
    }

    private static void respond(HttpExchange e, int status, byte[] body) throws IOException {
        e.sendResponseHeaders(status, body.length);
        e.getResponseBody().write(body);
        e.close();
    }

    private static void pause(int ms) {
        try {
            Thread.sleep(ms);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    @Tag("rf-06_05")
    @DisplayName("rf-06_05 IPFS: archiviazione multipart e recupero degli stessi byte")
    void ipfs() throws IOException {
        var a = new IpfsArchive(fakeKubo(0), Duration.ofSeconds(5));
        byte[] sbom = "{\"bomFormat\":\"CycloneDX\"}".getBytes();
        String ref = a.store(sbom);
        assertThat(ref).startsWith("ipfs://bafy");
        assertThat(addQuery.split("&")).containsExactlyInAnyOrder("pin=true", "cid-version=1");
        assertThat(a.retrieve(ref)).isEqualTo(sbom);
        assertThatThrownBy(() -> a.retrieve("ipfs://inesistente")).isInstanceOf(ArchiveUnreachableException.class)
                .hasMessageContaining("HTTP 500");
        assertThatThrownBy(() -> a.retrieve("file:///x")).isInstanceOf(BeGrapeException.class);
    }

    @Test
    @Tag("rnf-06")
    @DisplayName("rnf-06 IPFS lento o assente: ArchiveUnreachableException entro il timeout")
    void ipfsTimeout() throws IOException {
        var slow = new IpfsArchive(fakeKubo(3000), Duration.ofMillis(300));
        String ref = slow.store("x".getBytes());
        assertThatThrownBy(() -> slow.retrieve(ref)).isInstanceOf(ArchiveUnreachableException.class)
                .hasMessageContaining("Azione:");
        var missing = new IpfsArchive(URI.create("http://127.0.0.1:1"), Duration.ofSeconds(1));
        assertThatThrownBy(() -> missing.store("x".getBytes())).isInstanceOf(ArchiveUnreachableException.class);
    }

    @Test
    @Tag("rnf-06")
    @DisplayName("rnf-06 IPFS si blocca a metà risposta: ArchiveUnreachableException entro il timeout")
    void ipfsStalledBody() throws IOException {
        URI api = startServer();
        server.createContext("/api/v0/cat", e -> {
            e.sendResponseHeaders(200, 10);
            e.getResponseBody().write('x');
            e.getResponseBody().flush();
            pause(3000);
            e.close();
        });
        var a = new IpfsArchive(api, Duration.ofMillis(300));
        long start = System.nanoTime();
        assertThatThrownBy(() -> a.retrieve("ipfs://bafy")).isInstanceOf(ArchiveUnreachableException.class);
        assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(2));
    }

    @Test
    @Tag("rnf-06")
    @DisplayName("rnf-06 IPFS risponde senza un CID valido: ArchiveUnreachableException")
    void ipfsInvalidResponse() throws IOException {
        URI api = startServer();
        var a = new IpfsArchive(api, Duration.ofSeconds(5));
        for (String response : new String[]{"non è JSON", "{}", "{\"Hash\":\"\"}"}) {
            var context = server.createContext("/api/v0/add", e -> {
                e.getRequestBody().readAllBytes();
                respond(e, 200, response.getBytes(StandardCharsets.UTF_8));
            });
            assertThatThrownBy(() -> a.store("x".getBytes())).as(response)
                    .isInstanceOf(ArchiveUnreachableException.class);
            server.removeContext(context);
        }
    }

    @Test
    @Tag("rnf-06")
    @DisplayName("rnf-06 attesa di IPFS interrotta: ArchiveUnreachableException e flag di interruzione ripristinato")
    void ipfsInterrupted() throws IOException {
        var a = new IpfsArchive(fakeKubo(1000), Duration.ofSeconds(5));
        String ref = a.store("x".getBytes());
        boolean interrupted;
        try {
            Thread.currentThread().interrupt();
            assertThatThrownBy(() -> a.retrieve(ref)).isInstanceOf(ArchiveUnreachableException.class)
                    .hasCauseInstanceOf(InterruptedException.class);
        } finally {
            // Legge e azzera il flag, per non interrompere i test successivi.
            interrupted = Thread.interrupted();
        }
        assertThat(interrupted).isTrue();
    }

    @Test
    @Tag("rf-06_05")
    @DisplayName("rf-06_05 URL di IPFS senza http/https o senza host: BeGrapeException con azione correttiva")
    void ipfsInvalidUrl() {
        for (String url : new String[]{"localhost:5001", "127.0.0.1", "ftp://127.0.0.1:5001", "http:///api"}) {
            assertThatThrownBy(() -> new IpfsArchive(URI.create(url), Duration.ofSeconds(1))).as(url)
                    .isInstanceOf(BeGrapeException.class)
                    .hasMessageContaining(url)
                    .hasMessageContaining("Azione: indicare l'URL completo");
        }
    }

    @Test
    @Tag("rf-06_05")
    @DisplayName("rf-06_05 file system: archiviazione, recupero e alterazione rilevabile")
    void fileSystem() throws IOException {
        var a = new FileSystemArchive(dir.resolve("archive"));
        String ref = a.store("sbom".getBytes());
        assertThat(ref).startsWith("file:").endsWith(Sha256.sha256("sbom".getBytes()) + ".json");
        assertThat(a.retrieve(ref)).isEqualTo("sbom".getBytes());
        Files.write(Path.of(URI.create(ref)), "sbon".getBytes());
        assertThat(Sha256.sha256(a.retrieve(ref))).isNotEqualTo(Sha256.sha256("sbom".getBytes()));
        assertThatThrownBy(() -> a.retrieve("ipfs://x")).isInstanceOf(BeGrapeException.class);
        assertThatThrownBy(() -> a.retrieve(dir.resolve("manca.json").toUri().toString()))
                .isInstanceOf(ArchiveUnreachableException.class);
        Files.writeString(dir.resolve("file"), "");
        assertThatThrownBy(() -> new FileSystemArchive(dir.resolve("file")).store("x".getBytes()))
                .isInstanceOf(ArchiveUnreachableException.class);
    }
}
