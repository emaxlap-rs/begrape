package it.poliba.begrape.demone;

import com.sun.net.httpserver.HttpServer;
import it.poliba.begrape.dominio.Alert;
import it.poliba.begrape.dominio.Gravita;
import it.poliba.begrape.dominio.RichiestaRegistrazione;
import it.poliba.begrape.dominio.Ruolo;
import it.poliba.begrape.errori.BeGrapeException;
import it.poliba.begrape.testkit.ClientRegistroInMemoria;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DemoneTest {

    static final String D = "pkg:maven/x/d@1.0.0";
    static final String C = "pkg:maven/x/c@1.0.0";
    static final String A = "pkg:maven/x/a@1.0.0";
    static final Alert ALERT = new Alert(A, D, "CVE-1", Gravita.HIGH, 7, "0xabc");

    @TempDir
    Path dir;

    ClientRegistroInMemoria registro() {
        var r = new ClientRegistroInMemoria().conRuolo(Ruolo.REGISTRANTE, "0xr").conRuolo(Ruolo.SEGNALATORE, "0xs").comeAccount("0xr");
        r.registra(RichiestaRegistrazione.dipendenza(D, "", List.of()));
        r.registra(RichiestaRegistrazione.dipendenza(C, "", List.of(D)));
        r.registra(RichiestaRegistrazione.dipendenza(A, "", List.of(C)));
        return r;
    }

    Path config(String testo) throws IOException {
        Path f = dir.resolve("demone.properties");
        Files.writeString(f, testo);
        return f;
    }

    @Test
    @Tag("rf-09_03")
    @Tag("rnf-17")
    @Tag("rnf-31")
    @DisplayName("rf-09_03 rnf-17 rnf-31 il demone inoltra al canale log una riga JSON per alert osservato, senza credenziali")
    void canaleLog() throws IOException {
        var registro = registro();
        var out = new ByteArrayOutputStream();
        var err = new ByteArrayOutputStream();
        var c = ConfigurazioneDemone.leggi(config("purl.osservati=" + A + ", " + C + "\ncanale=log\n"), Map.of());
        List<String> accountUsati = new CopyOnWriteArrayList<>();
        try (var s = Principale.avvia(c, conf -> {
            accountUsati.add("lettura");
            return registro.vista(null);
        }, new PrintStream(out, true), new PrintStream(err, true))) {
            registro.comeAccount("0xs").segnala(D, "CVE-2021-44228", Gravita.CRITICAL);
        }
        String[] righe = out.toString(StandardCharsets.UTF_8).strip().split("\n");
        assertThat(righe).hasSize(2);
        assertThat(righe[0]).contains("\"colpito\":\"" + C + "\"").contains("\"origine\":\"" + D + "\"")
                .contains("\"idVulnerabilita\":\"CVE-2021-44228\"").contains("\"gravita\":\"critical\"")
                .contains("\"blocco\"").contains("\"transazione\"");
        assertThat(righe[1]).contains("\"colpito\":\"" + A + "\"");
        assertThat(err.toString()).contains("in ascolto");
    }

    @Test
    @Tag("rf-09_03")
    @DisplayName("rf-09_03 canale log su file")
    void canaleFile() throws IOException {
        var registro = registro();
        Path log = dir.resolve("alert.jsonl");
        var c = ConfigurazioneDemone.leggi(config("purl.osservati=" + A + "\nlog.file=" + log + "\n"), Map.of());
        try (var s = Principale.avvia(c, conf -> registro.vista(null), System.out, new PrintStream(new ByteArrayOutputStream()))) {
            registro.comeAccount("0xs").segnala(D, "CVE-1", Gravita.LOW);
        }
        assertThat(Files.readString(log)).contains("\"colpito\":\"" + A + "\"");
        var cattivo = ConfigurazioneDemone.leggi(config("purl.osservati=" + A + "\nlog.file=" + dir + "/no/x\n"), Map.of());
        assertThatThrownBy(() -> Principale.avvia(cattivo, conf -> registro.vista(null), System.out, System.err))
                .isInstanceOf(BeGrapeException.class).hasMessageContaining("log.file");
    }

    @Test
    @Tag("rf-09_03")
    @DisplayName("rf-09_03 canale webhook: POST JSON; errori del canale non fermano il demone")
    void canaleWebhook() throws IOException {
        List<String> ricevuti = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/ok", e -> {
            ricevuti.add(e.getRequestHeaders().getFirst("Content-Type") + " " + new String(e.getRequestBody().readAllBytes()));
            e.sendResponseHeaders(204, -1);
            e.close();
        });
        server.createContext("/ko", e -> {
            e.sendResponseHeaders(500, -1);
            e.close();
        });
        server.start();
        try {
            String base = "http://127.0.0.1:" + server.getAddress().getPort();
            var registro = registro();
            var c = ConfigurazioneDemone.leggi(config("purl.osservati=" + A + "\ncanale=webhook\nwebhook.url=" + base + "/ok\n"), Map.of());
            try (var s = Principale.avvia(c, conf -> registro.vista(null), System.out, new PrintStream(new ByteArrayOutputStream()))) {
                registro.comeAccount("0xs").segnala(D, "CVE-1", Gravita.MEDIUM);
            }
            assertThat(ricevuti).singleElement().asString().startsWith("application/json").contains("\"colpito\":\"" + A + "\"");

            var err = new ByteArrayOutputStream();
            new DemoneNotifica(new CanaleWebhook(URI.create(base + "/ko"), Duration.ofSeconds(2)), new PrintStream(err, true)).suAlert(ALERT);
            assertThat(err.toString()).contains("non inoltrato").contains("500").contains("Azione:");
            assertThatThrownBy(() -> new CanaleWebhook(URI.create("http://127.0.0.1:1/x"), Duration.ofSeconds(1)).invia(ALERT))
                    .isInstanceOf(BeGrapeException.class).hasMessageContaining("non è raggiungibile");
        } finally {
            server.stop(0);
        }
    }

    @Test
    @Tag("rnf-31")
    @DisplayName("rnf-31 il demone si rifiuta di partire se la configurazione contiene una chiave")
    void rifiutaChiavi() throws IOException {
        assertThatThrownBy(() -> ConfigurazioneDemone.leggi(config("purl.osservati=" + A + "\nchiavePrivata=abc\n"), Map.of()))
                .isInstanceOf(BeGrapeException.class).hasMessageContaining("chiave").hasMessageContaining("Azione:");
        assertThatThrownBy(() -> ConfigurazioneDemone.leggi(config("purl.osservati=" + A + "\naltro=0x" + "4d".repeat(32) + "\n"), Map.of()))
                .isInstanceOf(BeGrapeException.class).hasMessageContaining("altro");
    }

    @Test
    @DisplayName("Configurazione: predefiniti, variabili d'ambiente, errori con causa e azione")
    void configurazione() throws IOException {
        var c = ConfigurazioneDemone.leggi(config("purl.osservati=" + A + "\n"), Map.of("BEGRAPE_URL_NODO", "http://anvil:8545"));
        assertThat(c.urlNodo()).isEqualTo("http://anvil:8545");
        assertThat(c.indirizzoRegistro()).isEqualTo("0x5FbDB2315678afecb367f032d93F642f64180aa3");
        assertThat(c.canale()).isEqualTo("log");
        assertThat(c.timeout()).isEqualTo(Duration.ofSeconds(30));
        var f = ConfigurazioneDemone.leggi(config("purl.osservati=" + A + "\nurlNodo=http://n:1\nindirizzoRegistro=0x1\n"),
                Map.of("BEGRAPE_URL_NODO", "http://anvil:8545"));
        assertThat(f.urlNodo()).as("il file prevale").isEqualTo("http://n:1");
        for (String errato : List.of("", "purl.osservati=" + A + "\ncanale=sms\n", "purl.osservati=" + A + "\ncanale=webhook\n",
                "purl.osservati=" + A + "\ntimeoutSecondi=molti\n")) {
            assertThatThrownBy(() -> ConfigurazioneDemone.leggi(config(errato), Map.of())).isInstanceOf(BeGrapeException.class)
                    .hasMessageContaining("Azione:");
        }
        assertThatThrownBy(() -> ConfigurazioneDemone.leggi(dir.resolve("manca"), Map.of())).hasMessageContaining("--config");
        assertThat(Principale.percorsoConfig(new String[]{"--config", "x.properties"})).isEqualTo(Path.of("x.properties"));
        assertThatThrownBy(() -> Principale.percorsoConfig(new String[]{})).hasMessageContaining("--config");
    }

    @Test
    @DisplayName("Nodo irraggiungibile all'avvio: errore con causa e azione")
    void nodoIrraggiungibile() throws IOException {
        var c = ConfigurazioneDemone.leggi(config("purl.osservati=" + A + "\n"), Map.of());
        assertThatThrownBy(() -> Principale.avvia(c, conf -> new ClientRegistroInMemoria().irraggiungibile(), System.out, System.err))
                .hasMessageContaining("non risponde").hasMessageContaining("Azione:");
    }
}
