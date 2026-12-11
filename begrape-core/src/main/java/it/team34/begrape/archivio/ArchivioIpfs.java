package it.team34.begrape.archivio;

import com.fasterxml.jackson.databind.ObjectMapper;
import it.team34.begrape.errori.ArchivioNonRaggiungibileException;
import it.team34.begrape.errori.BeGrapeException;
import it.team34.begrape.porte.ArchivioSbom;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.UUID;

/** Archivio su IPFS tramite l'API HTTP di Kubo, con java.net.http (rf-06_05, rnf-06). */
public class ArchivioIpfs implements ArchivioSbom {

    private static final String PREFISSO = "ipfs://";

    private final URI api;
    private final Duration timeout;
    private final HttpClient http;

    public ArchivioIpfs(URI api, Duration timeout) {
        this.api = api;
        this.timeout = timeout;
        this.http = HttpClient.newBuilder().connectTimeout(timeout).build();
    }

    @Override
    public String archivia(byte[] sbom) {
        String confine = "begrape-" + UUID.randomUUID();
        var corpo = new ByteArrayOutputStream();
        corpo.writeBytes(("--" + confine + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"bom.json\"\r\n"
                + "Content-Type: application/octet-stream\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        corpo.writeBytes(sbom);
        corpo.writeBytes(("\r\n--" + confine + "--\r\n").getBytes(StandardCharsets.UTF_8));
        HttpRequest richiesta = HttpRequest.newBuilder(api.resolve("/api/v0/add?pin=true&cid-version=1"))
                .timeout(timeout).header("Content-Type", "multipart/form-data; boundary=" + confine)
                .POST(HttpRequest.BodyPublishers.ofByteArray(corpo.toByteArray())).build();
        byte[] risposta = invia(richiesta);
        try {
            return PREFISSO + new ObjectMapper().readTree(risposta).path("Hash").asText();
        } catch (IOException e) {
            throw new ArchivioNonRaggiungibileException(api.toString(), e);
        }
    }

    @Override
    public byte[] recupera(String riferimento) {
        if (!riferimento.startsWith(PREFISSO)) {
            throw new BeGrapeException("Il riferimento " + riferimento + " non è un indirizzo IPFS",
                    "usare un archivio adatto al riferimento (ipfs:// per IPFS, file:// per il file system)");
        }
        String cid = riferimento.substring(PREFISSO.length());
        HttpRequest richiesta = HttpRequest.newBuilder(api.resolve("/api/v0/cat?arg=" + URLEncoder.encode(cid, StandardCharsets.UTF_8)))
                .timeout(timeout).POST(HttpRequest.BodyPublishers.noBody()).build();
        return invia(richiesta);
    }

    private byte[] invia(HttpRequest richiesta) {
        try {
            HttpResponse<byte[]> r = http.send(richiesta, HttpResponse.BodyHandlers.ofByteArray());
            if (r.statusCode() != 200) {
                throw new ArchivioNonRaggiungibileException(api + " (HTTP " + r.statusCode() + ": "
                        + new String(r.body(), StandardCharsets.UTF_8).strip() + ")");
            }
            return r.body();
        } catch (IOException e) {
            throw new ArchivioNonRaggiungibileException(api.toString(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ArchivioNonRaggiungibileException(api.toString(), e);
        }
    }
}
