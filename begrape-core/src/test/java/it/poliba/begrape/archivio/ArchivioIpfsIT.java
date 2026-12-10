package it.poliba.begrape.archivio;

import it.poliba.begrape.BeGrape;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;

/** IPFS reale (Kubo): BEGRAPE_URL_IPFS oppure http://127.0.0.1:5001; saltato se non risponde. */
class ArchivioIpfsIT {

    @Test
    @Tag("rf-06_05")
    @DisplayName("rf-06_05 IPFS reale: archiviazione e recupero degli stessi byte")
    void ipfsReale() throws Exception {
        String url = System.getenv().getOrDefault("BEGRAPE_URL_IPFS", BeGrape.URL_IPFS);
        try {
            HttpClient.newHttpClient().send(HttpRequest.newBuilder(URI.create(url + "/api/v0/version"))
                    .POST(HttpRequest.BodyPublishers.noBody()).timeout(Duration.ofSeconds(3)).build(), HttpResponse.BodyHandlers.discarding());
        } catch (java.io.IOException e) {
            Assumptions.abort("IPFS non raggiungibile su " + url + ": test saltato");
        }
        var a = new ArchivioIpfs(URI.create(url), Duration.ofSeconds(30));
        byte[] sbom = ("{\"bomFormat\":\"CycloneDX\",\"t\":" + System.nanoTime() + "}").getBytes();
        String rif = a.archivia(sbom);
        assertThat(rif).startsWith("ipfs://");
        assertThat(a.recupera(rif)).isEqualTo(sbom);
    }
}
