package it.team34.begrape.daemon;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.types.Alert;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;

/**
 * POST JSON verso un URL di webhook. Ai campi dell'alert aggiunge lo stesso riassunto leggibile in {@code text}
 * (richiesto da Slack) e in {@code content} (richiesto da Discord); ntfy accetta qualunque corpo.
 * I messaggi d'errore citano solo l'host: il percorso dell'URL può contenere un token.
 */
public class WebhookChannel implements NotificationChannel {

    private static final int MAX_ATTEMPTS = 3;

    private final String host;
    private final HttpRequest.Builder request;
    private final HttpClient http;

    public WebhookChannel(URI url, Duration timeout) {
        try {
            this.request = HttpRequest.newBuilder(url);
        } catch (IllegalArgumentException e) {
            throw new BeGrapeException("L'URL del webhook non è un indirizzo http o https valido",
                    "correggere webhook.url nel file di configurazione del demone, per esempio https://ntfy.sh/argomento");
        }
        this.request.timeout(timeout).header("Content-Type", "application/json");
        this.host = url.getHost();
        this.http = HttpClient.newBuilder().connectTimeout(timeout).build();
    }

    /** Ritenta su 429, 5xx ed errori di rete, aspettando 1 s e poi 2 s; nel frattempo blocca il chiamante. */
    @Override
    public void send(Alert alert) {
        HttpRequest post = request.copy().POST(HttpRequest.BodyPublishers.ofString(body(alert))).build();
        try {
            for (int attempt = 1; ; attempt++) {
                BeGrapeException failure;
                try {
                    int status = status(post);
                    if (status < 300) {
                        return;
                    }
                    failure = new BeGrapeException("Il webhook su " + host + " ha risposto " + status,
                            "controllare webhook.url nel file di configurazione del demone");
                    if (status != 429 && status < 500) {
                        throw failure;
                    }
                } catch (IOException e) {
                    failure = new BeGrapeException("Il webhook su " + host + " non è raggiungibile",
                            "controllare webhook.url e la rete", e);
                }
                if (attempt == MAX_ATTEMPTS) {
                    throw failure;
                }
                Thread.sleep(Duration.ofSeconds(attempt));
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new BeGrapeException("Invio al webhook interrotto", "riavviare il demone", e);
        }
    }

    /** Non attende il corpo: su Java 21 il timeout della richiesta non lo copre e l'invio potrebbe non finire mai. */
    private int status(HttpRequest post) throws IOException, InterruptedException {
        var response = http.send(post, HttpResponse.BodyHandlers.ofInputStream());
        response.body().close();
        return response.statusCode();
    }

    private static String body(Alert alert) {
        // I backtick evitano che un valore come @everyone diventi una menzione.
        String summary = "Vulnerabilità `%s` (%s) su `%s`, origine `%s`".formatted(alert.vulnerabilityId(),
                alert.severity().text(), alert.affected(), alert.origin());
        Map<String, Object> fields = NotificationChannel.fields(alert);
        fields.put("text", summary);
        fields.put("content", summary);
        return NotificationChannel.json(fields);
    }
}
