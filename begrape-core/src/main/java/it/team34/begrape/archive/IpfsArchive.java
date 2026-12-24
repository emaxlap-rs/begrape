package it.team34.begrape.archive;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import it.team34.begrape.errors.ArchiveUnreachableException;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.interfaces.SbomArchive;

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
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

/** Archivio su IPFS tramite l'API HTTP di Kubo, con java.net.http (rf-06_05, rnf-06). */
public class IpfsArchive implements SbomArchive {

    private static final String PREFIX = "ipfs://";
    /**
     * CIDv0: multihash SHA-256 in base58btc, sempre 46 caratteri. CIDv1: base32 minuscolo (prefisso b), l'unica base
     * che Kubo restituisce ad add; "a" e poi "e"-"h" codificano la versione 1, il digest è di almeno 32 byte.
     */
    private static final Pattern CID = Pattern.compile("Qm[1-9A-HJ-NP-Za-km-z]{44}|ba[e-h][a-z2-7]{56,}");

    private final URI api;
    private final Duration timeout;
    private final HttpClient http;

    public IpfsArchive(URI api, Duration timeout) {
        boolean isHttp = "http".equalsIgnoreCase(api.getScheme()) || "https".equalsIgnoreCase(api.getScheme());
        if (!isHttp || api.getHost() == null) {
            throw new BeGrapeException("L'URL di IPFS " + api + " non è un indirizzo http o https valido",
                    "indicare l'URL completo, ad es. http://127.0.0.1:5001, con begrape.ipfsUrl / BEGRAPE_IPFS_URL");
        }
        this.api = api;
        this.timeout = timeout;
        this.http = HttpClient.newBuilder().connectTimeout(timeout).build();
    }

    @Override
    public String store(byte[] sbom) {
        String boundary = "begrape-" + UUID.randomUUID();
        var body = new ByteArrayOutputStream();
        body.writeBytes(("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"bom.json\"\r\n"
                + "Content-Type: application/octet-stream\r\n\r\n").getBytes(StandardCharsets.UTF_8));
        body.writeBytes(sbom);
        body.writeBytes(("\r\n--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8));
        HttpRequest request = HttpRequest.newBuilder(api.resolve("/api/v0/add?pin=true&cid-version=1"))
                .timeout(timeout).header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(HttpRequest.BodyPublishers.ofByteArray(body.toByteArray())).build();
        byte[] response = send(request);
        try {
            JsonNode hash = new ObjectMapper().readTree(response).path("Hash");
            if (!hash.isTextual() || !CID.matcher(hash.textValue()).matches()) {
                throw new ArchiveUnreachableException(api + " (risposta senza un CID valido)");
            }
            return PREFIX + hash.textValue();
        } catch (IOException e) {
            throw new ArchiveUnreachableException(api.toString(), e);
        }
    }

    @Override
    public byte[] retrieve(String sbomRef) {
        if (!sbomRef.startsWith(PREFIX)) {
            throw new BeGrapeException("Il riferimento " + sbomRef + " non è un indirizzo IPFS",
                    "usare un archivio adatto al riferimento (ipfs:// per IPFS, file:// per il file system)");
        }
        String cid = sbomRef.substring(PREFIX.length());
        HttpRequest request = HttpRequest.newBuilder(api.resolve("/api/v0/cat?arg=" + URLEncoder.encode(cid, StandardCharsets.UTF_8)))
                .timeout(timeout).POST(HttpRequest.BodyPublishers.noBody()).build();
        return send(request);
    }

    /** Il timeout di HttpRequest si ferma alle intestazioni: l'attesa sul future copre anche il corpo della risposta. */
    private byte[] send(HttpRequest request) {
        var pending = http.sendAsync(request, HttpResponse.BodyHandlers.ofByteArray());
        try {
            HttpResponse<byte[]> r = pending.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
            if (r.statusCode() != 200) {
                throw new ArchiveUnreachableException(api + " (HTTP " + r.statusCode() + ": "
                        + new String(r.body(), StandardCharsets.UTF_8).strip() + ")");
            }
            return r.body();
        } catch (ExecutionException e) {
            throw new ArchiveUnreachableException(api.toString(), e.getCause());
        } catch (TimeoutException e) {
            pending.cancel(true);
            throw new ArchiveUnreachableException(api.toString(), e);
        } catch (InterruptedException e) {
            pending.cancel(true);
            Thread.currentThread().interrupt();
            throw new ArchiveUnreachableException(api.toString(), e);
        }
    }
}
