package it.poliba.begrape.demone;

import it.poliba.begrape.dominio.Alert;
import it.poliba.begrape.errori.BeGrapeException;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/** POST JSON verso un URL (ntfy, Slack, Discord... tramite il loro URL di webhook). */
public class CanaleWebhook implements CanaleNotifica {

    private final URI url;
    private final Duration timeout;
    private final HttpClient http;

    public CanaleWebhook(URI url, Duration timeout) {
        this.url = url;
        this.timeout = timeout;
        this.http = HttpClient.newBuilder().connectTimeout(timeout).build();
    }

    @Override
    public void invia(Alert alert) {
        HttpRequest r = HttpRequest.newBuilder(url).timeout(timeout).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(CanaleNotifica.json(alert))).build();
        try {
            int codice = http.send(r, HttpResponse.BodyHandlers.discarding()).statusCode();
            if (codice >= 300) {
                throw new BeGrapeException("Il webhook " + url + " ha risposto " + codice,
                        "controllare webhook.url nel file di configurazione del demone");
            }
        } catch (IOException e) {
            throw new BeGrapeException("Il webhook " + url + " non è raggiungibile", "controllare webhook.url e la rete", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new BeGrapeException("Invio al webhook interrotto", "riavviare il demone", e);
        }
    }
}
