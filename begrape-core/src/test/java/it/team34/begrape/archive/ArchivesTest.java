package it.team34.begrape.archive;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import it.team34.begrape.errors.ArchiveUnreachableException;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.sbom.Sha256;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ArchivesTest {

    /** CID reali: blocco raw vuoto (v1) e cartella vuota (v0). */
    private static final String CID_V0 = "QmdfTbBqBPQ7VNxZEYEj14VmRuZBkqFbiwReogJgS1zR1n";
    private static final String CID_V1 = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";

    @TempDir
    Path dir;
    HttpServer server;
    /** Parametri dell'ultima chiamata ad /api/v0/add, scritti dal thread del server. */
    volatile String addQuery;

    /** Imita /api/v0/add e /api/v0/cat di Kubo; il CID è quello del file nel corpo multipart come blocco raw. */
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
            String cid = cidV1(file);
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

    /** CIDv1 in base32: versione 1, codec raw (0x55), multihash SHA-256 (0x12, 32 byte). */
    private static String cidV1(byte[] file) {
        byte[] cid = HexFormat.of().parseHex("01551220" + Sha256.sha256(file));
        // 36 byte = 288 bit: due bit di riempimento portano a 58 cifre da 5 bit; la prima, zero, è la "a" iniziale.
        String digits = new BigInteger(1, cid).shiftLeft(2).toString(32);
        var text = new StringBuilder("ba");
        for (char c : digits.toCharArray()) {
            text.append("abcdefghijklmnopqrstuvwxyz234567".charAt(Character.digit(c, 32)));
        }
        return text.toString();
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
        assertThat(ref).isEqualTo("ipfs://" + cidV1(sbom));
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

    /** Archivia su un finto Kubo che ad /api/v0/add dà sempre la risposta indicata. */
    private static String storeWithResponse(String response) throws IOException {
        HttpServer kubo = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        kubo.createContext("/api/v0/add", e -> {
            e.getRequestBody().readAllBytes();
            respond(e, 200, response.getBytes(StandardCharsets.UTF_8));
        });
        kubo.start();
        try {
            URI api = URI.create("http://127.0.0.1:" + kubo.getAddress().getPort());
            return new IpfsArchive(api, Duration.ofSeconds(5)).store("x".getBytes());
        } finally {
            kubo.stop(0);
        }
    }

    private static void assertInvalidResponse(String response) {
        assertThatThrownBy(() -> storeWithResponse(response)).as(response)
                .isInstanceOf(ArchiveUnreachableException.class);
    }

    @Test
    @Tag("rnf-06")
    @DisplayName("rnf-06 IPFS risponde con JSON malformato o senza Hash: ArchiveUnreachableException")
    void ipfsMalformedResponse() {
        for (String response : new String[]{"non è JSON", "{\"Hash\":", "", "null", "[]", "{}"}) {
            assertInvalidResponse(response);
        }
    }

    @Test
    @Tag("rnf-06")
    @DisplayName("rnf-06 IPFS risponde con Hash null: ArchiveUnreachableException, mai ipfs://null")
    void ipfsNullHash() {
        assertInvalidResponse("{\"Hash\":null}");
    }

    @Test
    @Tag("rnf-06")
    @DisplayName("rnf-06 IPFS risponde con un Hash che non è una stringa: ArchiveUnreachableException")
    void ipfsNonTextualHash() {
        for (String hash : new String[]{"12345", "true", "{}", "[\"" + CID_V1 + "\"]"}) {
            assertInvalidResponse("{\"Hash\":" + hash + "}");
        }
    }

    @Test
    @Tag("rnf-06")
    @DisplayName("rnf-06 IPFS risponde con un Hash che non è un CID: ArchiveUnreachableException")
    void ipfsInvalidCid() {
        for (String hash : new String[]{"", "   ", "null", "../etc/passwd", "foo/bar", "bafy", "Qm",
                CID_V1 + "/bom.json", CID_V1 + " ", " " + CID_V1, CID_V1 + "\\n",
                // Caratteri fuori dagli alfabeti: 1 per base32, 0 e l per base58btc.
                CID_V1.replace('u', '1'), CID_V0.replace('n', '0'), CID_V0.replace('n', 'l'),
                // Lunghezze errate.
                CID_V1.substring(0, 58), CID_V0.substring(0, 45), CID_V0 + "n"}) {
            assertInvalidResponse("{\"Hash\":\"" + hash + "\"}");
        }
    }

    @Test
    @Tag("rf-06_05")
    @DisplayName("rf-06_05 IPFS risponde con un CIDv1 o un CIDv0 valido: riferimento ipfs://")
    void ipfsValidCid() throws IOException {
        for (String cid : new String[]{CID_V1, "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi", CID_V0}) {
            assertThat(storeWithResponse("{\"Name\":\"bom.json\",\"Hash\":\"" + cid + "\"}")).isEqualTo("ipfs://" + cid);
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
        String name = Sha256.sha256("sbom".getBytes()) + ".json";
        assertThat(ref).isEqualTo("file:" + name);
        assertThat(a.retrieve(ref)).isEqualTo("sbom".getBytes());
        Files.write(dir.resolve("archive").resolve(name), "sbon".getBytes());
        assertThat(Sha256.sha256(a.retrieve(ref))).isNotEqualTo(Sha256.sha256("sbom".getBytes()));
        assertThatThrownBy(() -> a.retrieve("ipfs://x")).isInstanceOf(BeGrapeException.class);
        assertThatThrownBy(() -> a.retrieve("file:" + "0".repeat(64) + ".json"))
                .isInstanceOf(ArchiveUnreachableException.class);
        Files.writeString(dir.resolve("file"), "");
        assertThatThrownBy(() -> new FileSystemArchive(dir.resolve("file")).store("x".getBytes()))
                .isInstanceOf(ArchiveUnreachableException.class);
    }

    @Test
    @Tag("rf-06_05")
    @DisplayName("rf-06_05 file system: file mancante o altra cartella, causa e azione sull'archivio locale")
    void fileSystemRetrieveError() {
        String ref = new FileSystemArchive(dir.resolve("archive")).store("sbom".getBytes());
        Path other = dir.resolve("other");
        assertLocalError(() -> new FileSystemArchive(other).retrieve(ref),
                "Impossibile leggere " + ref + " nella cartella dell'archivio locale " + other,
                "usata per la registrazione", "il file esista", "permessi di lettura");
    }

    @Test
    @Tag("rnf-28")
    @DisplayName("rnf-28 file system: il riferimento non contiene il percorso dell'archivio")
    void fileSystemReferenceWithoutPath() {
        Path directory = dir.resolve("home").resolve("mario.rossi").resolve("archive");
        String ref = new FileSystemArchive(directory).store("sbom".getBytes());
        assertThat(ref).matches("file:[0-9a-f]{64}\\.json").doesNotContain("mario.rossi", "/", "\\");
    }

    @Test
    @Tag("rnf-28")
    @DisplayName("rnf-28 file system: un riferimento con un percorso è rifiutato e non fa uscire dalla cartella")
    void fileSystemRejectsPaths() throws IOException {
        var a = new FileSystemArchive(dir.resolve("archive"));
        String name = a.store("sbom".getBytes()).substring("file:".length());
        Path outside = Files.writeString(dir.resolve("altro.json"), "{}");
        for (String ref : new String[]{outside.toUri().toString(), "file:../altro.json", "file:/home/utente/x.json",
                "file:relativo.json", "file:./" + name, "file:" + name.toUpperCase(),
                "file:" + name.replace(".json", "").toUpperCase() + ".json", "file:" + name + ".bak", "file:"}) {
            assertThatThrownBy(() -> a.retrieve(ref)).as(ref).isInstanceOf(BeGrapeException.class)
                    .hasMessageContaining("non è valido per l'archivio locale").hasMessageContaining("Azione:");
        }
    }

    @Test
    @Tag("rf-06_05")
    @DisplayName("rf-06_05 file system: cartella non utilizzabile, causa e azione sulla cartella locale")
    void fileSystemStoreError() throws IOException {
        Path file = Files.writeString(dir.resolve("file"), "");
        assertLocalError(() -> new FileSystemArchive(file).store("x".getBytes()),
                "Impossibile scrivere nella cartella dell'archivio locale " + file,
                "sia una cartella", "permessi di scrittura");
    }

    private static void assertLocalError(ThrowingCallable call, String reason, String... action) {
        assertThatThrownBy(call).isInstanceOfSatisfying(ArchiveUnreachableException.class, e -> {
            assertThat(e.reason()).isEqualTo(reason);
            assertThat(e.correctiveAction()).contains(action);
            assertThat(e.getMessage()).doesNotContainIgnoringCase("ipfs").doesNotContainIgnoringCase("kubo");
            assertThat(e.getCause()).isNotNull();
        });
    }
}
