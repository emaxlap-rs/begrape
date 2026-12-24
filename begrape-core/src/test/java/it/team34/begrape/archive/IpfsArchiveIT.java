package it.team34.begrape.archive;

import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/** IPFS reale (Kubo): BEGRAPE_IPFS_URL oppure http://127.0.0.1:5001; saltato se non risponde. */
class IpfsArchiveIT {

    private static final String DEFAULT_IPFS_URL = "http://127.0.0.1:5001";

    /** docker-compose.yml passa la variabile vuota quando non è impostata: vale come assente. */
    private static String ipfsUrl() {
        String url = System.getenv("BEGRAPE_IPFS_URL");
        return url == null || url.isBlank() ? DEFAULT_IPFS_URL : url;
    }

    @Test
    @Tag("rf-06_05")
    @DisplayName("rf-06_05 IPFS reale: archiviazione e recupero degli stessi byte")
    void realIpfs() throws Exception {
        String url = ipfsUrl();
        int status = 0;
        try {
            status = HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(url + "/api/v0/version"))
                    .POST(HttpRequest.BodyPublishers.noBody()).timeout(Duration.ofSeconds(3)).build(), HttpResponse.BodyHandlers.discarding()).statusCode();
        } catch (IOException e) {
            Assumptions.abort("IPFS non raggiungibile su " + url + ": test saltato");
        }
        assertThat(status).as("stato HTTP di /api/v0/version").isEqualTo(200);
        var a = new IpfsArchive(URI.create(url), Duration.ofSeconds(30));
        byte[] sbom = ("{\"bomFormat\":\"CycloneDX\",\"t\":" + System.nanoTime() + "}").getBytes();
        String ref = a.store(sbom);
        assertThat(ref).startsWith("ipfs://");
        assertThat(a.retrieve(ref)).isEqualTo(sbom);
    }
}
