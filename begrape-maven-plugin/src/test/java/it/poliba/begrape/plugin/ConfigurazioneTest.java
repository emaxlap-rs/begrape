package it.poliba.begrape.plugin;

import it.poliba.begrape.dominio.Gravita;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ConfigurazioneTest {

    @TempDir
    Path dir;
    static final String CHIAVE = "3c".repeat(32); // fittizia, generata per il test

    private Configurazione.Grezza vuota() {
        return new Configurazione.Grezza(null, null, null, null, null, null, null, null, null);
    }

    @Test
    @Tag("rf-03_01")
    @Tag("ru-04")
    @DisplayName("rf-03_01 predefiniti: soglia high, nodo e registro locali, nessun parametro obbligatorio")
    void predefiniti() {
        var c = Configurazione.risolvi(vuota(), Map.of(), dir);
        assertThat(c.soglia()).isEqualTo(Gravita.HIGH);
        assertThat(c.urlNodo()).isEqualTo("http://127.0.0.1:8545");
        assertThat(c.indirizzoRegistro()).isEqualTo("0x5FbDB2315678afecb367f032d93F642f64180aa3");
        assertThat(c.falliSeRegistroIrraggiungibile()).isTrue();
        assertThat(c.percorsoGrype()).isEqualTo("grype");
        assertThat(c.urlIpfs()).isEqualTo("http://127.0.0.1:5001");
        assertThat(c.timeout().toSeconds()).isEqualTo(30);
        assertThat(c.chiaveRegistrante()).isEmpty();
    }

    @Test
    @DisplayName("§3.1 variabili d'ambiente come alternativa; il parametro Maven prevale")
    void ambienteEParametro() {
        Map<String, String> env = Map.of("BEGRAPE_URL_NODO", "http://anvil:8545", "BEGRAPE_URL_IPFS", "http://ipfs:5001",
                "BEGRAPE_PERCORSO_GRYPE", "/opt/grype", "BEGRAPE_INDIRIZZO_REGISTRO", "0x" + "a".repeat(40),
                "BEGRAPE_CHIAVE_SEGNALATORE", CHIAVE);
        var c = Configurazione.risolvi(vuota(), env, dir);
        assertThat(c.urlNodo()).isEqualTo("http://anvil:8545");
        assertThat(c.urlIpfs()).isEqualTo("http://ipfs:5001");
        assertThat(c.percorsoGrype()).isEqualTo("/opt/grype");
        assertThat(c.chiaveSegnalatore()).contains(CHIAVE);
        var p = Configurazione.risolvi(new Configurazione.Grezza("LOW", "http://altro", null, false, null, null, 5, null, null), env, dir);
        assertThat(p.urlNodo()).isEqualTo("http://altro");
        assertThat(p.soglia()).isEqualTo(Gravita.LOW);
        assertThat(p.falliSeRegistroIrraggiungibile()).isFalse();
        assertThat(p.toString()).doesNotContain(CHIAVE).contains("segnalatore=true");
    }

    @Test
    @Tag("rf-04_03")
    @DisplayName("rf-04_03 parametri non validi: l'errore nomina il parametro")
    void nonValidi() {
        assertThatThrownBy(() -> Configurazione.risolvi(new Configurazione.Grezza("alta", null, null, null, null, null, null, null, null), Map.of(), dir))
                .hasMessageContaining("begrape.soglia").hasMessageContaining("Azione:");
        assertThatThrownBy(() -> Configurazione.risolvi(new Configurazione.Grezza(null, null, "0x12", null, null, null, null, null, null), Map.of(), dir))
                .hasMessageContaining("begrape.indirizzoRegistro");
        assertThatThrownBy(() -> Configurazione.risolvi(new Configurazione.Grezza(null, null, null, null, null, null, 0, null, null), Map.of(), dir))
                .hasMessageContaining("begrape.timeoutSecondi");
        assertThatThrownBy(() -> Configurazione.risolvi(vuota(), Map.of("BEGRAPE_CHIAVE_REGISTRANTE", "non-una-chiave"), dir))
                .hasMessageContaining("begrape.fileChiaveRegistrante").hasMessageNotContaining("non-una-chiave");
    }

    @Test
    @Tag("rf-04_03")
    @Tag("rnf-10")
    @DisplayName("rf-04_03 rnf-10 file della chiave: deve esistere ed essere fuori dal progetto")
    void fileChiave(@TempDir Path fuori) throws IOException {
        Path progetto = dir.resolve("progetto");
        Files.createDirectories(progetto);
        Path dentro = progetto.resolve("chiave.txt");
        Files.writeString(dentro, CHIAVE);
        assertThatThrownBy(() -> Configurazione.risolvi(new Configurazione.Grezza(null, null, null, null, null, null, null,
                dentro.toString(), null), Map.of(), progetto))
                .hasMessageContaining("begrape.fileChiaveRegistrante").hasMessageContaining("dentro il progetto");
        assertThatThrownBy(() -> Configurazione.risolvi(new Configurazione.Grezza(null, null, null, null, null, null, null,
                null, fuori.resolve("manca").toString()), Map.of(), progetto))
                .hasMessageContaining("begrape.fileChiaveSegnalatore").hasMessageContaining("non esiste");
        Path buona = fuori.resolve("chiave");
        Files.writeString(buona, "0x" + CHIAVE + "\n");
        var c = Configurazione.risolvi(new Configurazione.Grezza(null, null, null, null, null, null, null, buona.toString(), null),
                Map.of(), progetto);
        assertThat(c.chiaveRegistrante()).contains("0x" + CHIAVE);
        Path cartella = fuori.resolve("cartella");
        Files.createDirectories(cartella);
        assertThatThrownBy(() -> Configurazione.risolvi(new Configurazione.Grezza(null, null, null, null, null, null, null, cartella.toString(), null),
                Map.of(), progetto)).hasMessageContaining("non esiste");
    }
}
