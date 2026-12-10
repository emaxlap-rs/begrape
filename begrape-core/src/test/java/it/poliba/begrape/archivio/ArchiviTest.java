package it.poliba.begrape.archivio;

import com.sun.net.httpserver.HttpServer;
import it.poliba.begrape.errori.ArchivioNonRaggiungibileException;
import it.poliba.begrape.errori.BeGrapeException;
import it.poliba.begrape.sbom.Impronta;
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
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ArchiviTest {

    @TempDir
    Path dir;
    HttpServer server;

    /** Imita /api/v0/add e /api/v0/cat di Kubo; il "CID" è lo SHA-256 del corpo multipart. */
    private URI kuboFinto(int ritardoMs) throws IOException {
        Map<String, byte[]> dati = new HashMap<>();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/api/v0/add", e -> {
            byte[] corpo = e.getRequestBody().readAllBytes();
            String testo = new String(corpo, StandardCharsets.ISO_8859_1);
            int inizio = testo.indexOf("\r\n\r\n") + 4;
            int fine = testo.lastIndexOf("\r\n--");
            byte[] file = java.util.Arrays.copyOfRange(corpo, inizio, fine);
            String cid = "bafy" + Impronta.sha256(file).substring(0, 20);
            dati.put(cid, file);
            byte[] r = ("{\"Name\":\"bom.json\",\"Hash\":\"" + cid + "\"}").getBytes();
            e.sendResponseHeaders(200, r.length);
            e.getResponseBody().write(r);
            e.close();
        });
        server.createContext("/api/v0/cat", e -> {
            try {
                Thread.sleep(ritardoMs);
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            }
            String cid = e.getRequestURI().getQuery().substring(4);
            byte[] r = dati.get(cid);
            if (r == null) {
                r = "{\"Message\":\"not found\"}".getBytes();
                e.sendResponseHeaders(500, r.length);
            } else {
                e.sendResponseHeaders(200, r.length);
            }
            e.getResponseBody().write(r);
            e.close();
        });
        server.start();
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    }

    @AfterEach
    void ferma() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    @Tag("rf-06_05")
    @DisplayName("rf-06_05 IPFS: archiviazione multipart e recupero degli stessi byte")
    void ipfs() throws IOException {
        var a = new ArchivioIpfs(kuboFinto(0), Duration.ofSeconds(5));
        byte[] sbom = "{\"bomFormat\":\"CycloneDX\"}".getBytes();
        String rif = a.archivia(sbom);
        assertThat(rif).startsWith("ipfs://bafy");
        assertThat(a.recupera(rif)).isEqualTo(sbom);
        assertThatThrownBy(() -> a.recupera("ipfs://inesistente")).isInstanceOf(ArchivioNonRaggiungibileException.class)
                .hasMessageContaining("HTTP 500");
        assertThatThrownBy(() -> a.recupera("file:///x")).isInstanceOf(BeGrapeException.class);
    }

    @Test
    @Tag("rnf-06")
    @DisplayName("rnf-06 IPFS lento o assente: ArchivioNonRaggiungibileException entro il timeout")
    void ipfsTimeout() throws IOException {
        var lento = new ArchivioIpfs(kuboFinto(3000), Duration.ofMillis(300));
        String rif = lento.archivia("x".getBytes());
        assertThatThrownBy(() -> lento.recupera(rif)).isInstanceOf(ArchivioNonRaggiungibileException.class)
                .hasMessageContaining("Azione:");
        var assente = new ArchivioIpfs(URI.create("http://127.0.0.1:1"), Duration.ofSeconds(1));
        assertThatThrownBy(() -> assente.archivia("x".getBytes())).isInstanceOf(ArchivioNonRaggiungibileException.class);
    }

    @Test
    @Tag("rf-06_05")
    @DisplayName("rf-06_05 file system: archiviazione, recupero e alterazione rilevabile")
    void fileSystem() throws IOException {
        var a = new ArchivioFileSystem(dir.resolve("archivio"));
        String rif = a.archivia("sbom".getBytes());
        assertThat(rif).startsWith("file:");
        assertThat(a.recupera(rif)).isEqualTo("sbom".getBytes());
        Files.write(Path.of(URI.create(rif)), "sbon".getBytes());
        assertThat(Impronta.sha256(a.recupera(rif))).isNotEqualTo(Impronta.sha256("sbom".getBytes()));
        assertThatThrownBy(() -> a.recupera("ipfs://x")).isInstanceOf(BeGrapeException.class);
        assertThatThrownBy(() -> a.recupera(dir.resolve("manca.json").toUri().toString()))
                .isInstanceOf(ArchivioNonRaggiungibileException.class);
        Files.writeString(dir.resolve("file"), "");
        assertThatThrownBy(() -> new ArchivioFileSystem(dir.resolve("file")).archivia("x".getBytes()))
                .isInstanceOf(ArchivioNonRaggiungibileException.class);
    }
}
