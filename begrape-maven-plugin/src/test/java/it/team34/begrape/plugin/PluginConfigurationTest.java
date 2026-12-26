package it.team34.begrape.plugin;

import it.team34.begrape.types.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PluginConfigurationTest {

    @TempDir
    Path dir;
    static final String KEY = "3c".repeat(32); // fittizia, generata per il test

    private PluginConfiguration.Raw empty() {
        return new PluginConfiguration.Raw(null, null, null, null, null, null, null, null, null);
    }

    @Test
    @Tag("rf-03_01")
    @Tag("ru-04")
    @DisplayName("rf-03_01 predefiniti: soglia high, nodo e registro locali, nessun parametro obbligatorio")
    void defaults() {
        var c = PluginConfiguration.resolve(empty(), Map.of(), dir);
        assertThat(c.threshold()).isEqualTo(Severity.HIGH);
        assertThat(c.nodeUrl()).isEqualTo("http://127.0.0.1:8545");
        assertThat(c.registryAddress()).isEqualTo("0x5FbDB2315678afecb367f032d93F642f64180aa3");
        assertThat(c.failIfRegistryUnreachable()).isTrue();
        assertThat(c.grypePath()).isEqualTo("grype");
        assertThat(c.ipfsUrl()).isEqualTo("http://127.0.0.1:5001");
        assertThat(c.timeout().toSeconds()).isEqualTo(30);
        assertThat(c.registrantKey()).isEmpty();
    }

    @Test
    @DisplayName("§3.1 variabili d'ambiente come alternativa; il parametro Maven prevale")
    void environmentAndParameter() {
        Map<String, String> env = Map.of(
                "BEGRAPE_NODE_URL", "http://anvil:8545",
                "BEGRAPE_IPFS_URL", "http://ipfs:5001",
                "BEGRAPE_GRYPE_PATH", "/opt/grype",
                "BEGRAPE_REGISTRY_ADDRESS", "0x" + "a".repeat(40),
                "BEGRAPE_REPORTER_KEY", KEY);
        var c = PluginConfiguration.resolve(empty(), env, dir);
        assertThat(c.nodeUrl()).isEqualTo("http://anvil:8545");
        assertThat(c.ipfsUrl()).isEqualTo("http://ipfs:5001");
        assertThat(c.grypePath()).isEqualTo("/opt/grype");
        assertThat(c.reporterKey()).contains(KEY);
        var p = PluginConfiguration.resolve(
                new PluginConfiguration.Raw("LOW", "http://altro", null, false, null, null, 5, null, null),
                env, dir);
        assertThat(p.nodeUrl()).isEqualTo("http://altro");
        assertThat(p.threshold()).isEqualTo(Severity.LOW);
        assertThat(p.failIfRegistryUnreachable()).isFalse();
        assertThat(p.toString()).doesNotContain(KEY).contains("reporter=true");
    }

    @Test
    @Tag("rf-04_03")
    @DisplayName("rf-04_03 parametri non validi: l'errore nomina il parametro")
    void invalidParameters() {
        assertThatThrownBy(() -> PluginConfiguration.resolve(
                new PluginConfiguration.Raw("alta", null, null, null, null, null, null, null, null), Map.of(), dir))
                .hasMessageContaining("begrape.threshold").hasMessageContaining("Azione:");
        assertThatThrownBy(() -> PluginConfiguration.resolve(
                new PluginConfiguration.Raw(null, null, "0x12", null, null, null, null, null, null), Map.of(), dir))
                .hasMessageContaining("begrape.registryAddress");
        assertThatThrownBy(() -> PluginConfiguration.resolve(
                new PluginConfiguration.Raw(null, null, null, null, null, null, 0, null, null), Map.of(), dir))
                .hasMessageContaining("begrape.timeoutSeconds");
        assertThatThrownBy(() -> PluginConfiguration.resolve(
                empty(), Map.of("BEGRAPE_REGISTRANT_KEY", "non-una-chiave"), dir))
                .hasMessageContaining("begrape.registrantKeyFile").hasMessageNotContaining("non-una-chiave");
    }

    @Test
    @Tag("rf-04_03")
    @Tag("rnf-10")
    @DisplayName("rf-04_03 rnf-10 file della chiave: deve esistere ed essere fuori dal progetto")
    void keyFile(@TempDir Path outside) throws IOException {
        Path project = dir.resolve("progetto");
        Files.createDirectories(project);
        Path inside = project.resolve("chiave.txt");
        Files.writeString(inside, KEY);
        assertThatThrownBy(() -> PluginConfiguration.resolve(
                new PluginConfiguration.Raw(null, null, null, null, null, null, null, inside.toString(), null),
                Map.of(), project))
                .hasMessageContaining("begrape.registrantKeyFile").hasMessageContaining("dentro il progetto");
        assertThatThrownBy(() -> PluginConfiguration.resolve(
                new PluginConfiguration.Raw(null, null, null, null, null, null, null, null, outside.resolve("manca").toString()),
                Map.of(), project))
                .hasMessageContaining("begrape.reporterKeyFile").hasMessageContaining("non esiste");
        Path valid = outside.resolve("chiave");
        Files.writeString(valid, "0x" + KEY + "\n");
        var c = PluginConfiguration.resolve(
                new PluginConfiguration.Raw(null, null, null, null, null, null, null, valid.toString(), null),
                Map.of(), project);
        assertThat(c.registrantKey()).contains("0x" + KEY);
        assertThat(c.toString()).doesNotContain(KEY).contains("registrant=true");
        Path folder = outside.resolve("cartella");
        Files.createDirectories(folder);
        assertThatThrownBy(() -> PluginConfiguration.resolve(
                new PluginConfiguration.Raw(null, null, null, null, null, null, null, folder.toString(), null),
                Map.of(), project)).hasMessageContaining("non esiste");
    }

    @Test
    @Tag("rnf-10")
    @DisplayName("rnf-10 una chiave indicata per errore in un altro parametro non compare nel messaggio")
    void keyInWrongParameter() {
        assertThatThrownBy(() -> PluginConfiguration.resolve(
                new PluginConfiguration.Raw(null, null, null, null, null, null, null, KEY, null), Map.of(), dir))
                .hasMessageContaining("begrape.registrantKeyFile").hasMessageContaining("Azione:").hasMessageNotContaining(KEY);
        assertThatThrownBy(() -> PluginConfiguration.resolve(
                new PluginConfiguration.Raw(null, null, "0x" + KEY, null, null, null, null, null, null), Map.of(), dir))
                .hasMessageContaining("begrape.registryAddress").hasMessageNotContaining(KEY);
    }

    @Test
    @Tag("rf-04_03")
    @DisplayName("rf-04_03 URL di IPFS non valido: l'errore nomina il parametro")
    void invalidIpfsUrl() {
        for (String url : List.of("http://a b", "file:relativo")) {
            assertThatThrownBy(() -> PluginConfiguration.resolve(
                    new PluginConfiguration.Raw(null, null, null, null, null, url, null, null, null), Map.of(), dir)).as(url)
                    .isInstanceOf(InvalidParameterException.class)
                    .hasMessageContaining("begrape.ipfsUrl").hasMessageContaining("Azione:");
        }
        String folder = dir.toUri().toString();
        assertThat(PluginConfiguration.resolve(
                new PluginConfiguration.Raw(null, null, null, null, null, folder, null, null, null), Map.of(), dir).ipfsUrl())
                .isEqualTo(folder);
    }
}
