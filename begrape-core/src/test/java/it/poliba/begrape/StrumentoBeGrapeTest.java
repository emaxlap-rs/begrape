package it.poliba.begrape;

import it.poliba.begrape.archivio.ArchivioFileSystem;
import it.poliba.begrape.cli.StrumentoBeGrape;
import it.poliba.begrape.dominio.DocumentoSbom;
import it.poliba.begrape.dominio.Ruolo;
import it.poliba.begrape.registro.ClientRegistroWeb3j;
import it.poliba.begrape.testkit.NodoAnvil;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.web3j.utils.Numeric;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class StrumentoBeGrapeTest {

    @TempDir
    Path dir;
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    final ByteArrayOutputStream err = new ByteArrayOutputStream();

    int esegui(Map<String, String> env, String... args) {
        out.reset();
        err.reset();
        return StrumentoBeGrape.esegui(args, env, new PrintStream(out, true), new PrintStream(err, true));
    }

    @Test
    @Tag("rf-11_01")
    @Tag("rf-11_02")
    @Tag("rf-08_10")
    @DisplayName("rf-08_10 rf-11_01 rf-11_02 CLI: segnala, stato, ritira, verifica conforme e poi non conforme")
    void cli() throws Exception {
        try (NodoAnvil nodo = NodoAnvil.avvia()) {
            var admin = NodoAnvil.account(0);
            String indirizzo = ClientRegistroWeb3j.distribuisci(nodo.url(), admin, Duration.ofSeconds(30));
            String chiave = Numeric.toHexStringWithPrefixZeroPadded(admin.getEcKeyPair().getPrivateKey(), 64);
            String d = "pkg:maven/x/d@1.0.0";
            String a = "pkg:maven/x/a@1.0.0";
            String rif;
            try (BeGrape bg = BeGrape.builder().urlNodo(nodo.url()).indirizzoRegistro(indirizzo).credenziali(Optional.of(chiave))
                    .archivio(new ArchivioFileSystem(dir)).build()) {
                bg.concediRuolo(Ruolo.REGISTRANTE, admin.getAddress());
                bg.concediRuolo(Ruolo.SEGNALATORE, admin.getAddress());
                rif = bg.registraSbom(new DocumentoSbom(Optional.of(a), Map.of(a, "MIT", d, "MIT"), Map.of(a, List.of(d))),
                        Optional.of("{\"sbom\":1}".getBytes())).riferimentoProgetto().orElseThrow();
            }
            Map<String, String> env = new HashMap<>(Map.of("BEGRAPE_URL_NODO", nodo.url(), "BEGRAPE_INDIRIZZO_REGISTRO", indirizzo,
                    "BEGRAPE_URL_IPFS", dir.toUri().toString()));
            assertThat(esegui(env, "segnala", d, "CVE-1", "high")).isEqualTo(1);
            assertThat(err.toString()).contains("credenziali").contains("Azione:");
            env.put("BEGRAPE_CHIAVE_SEGNALATORE", chiave);
            assertThat(esegui(env, "segnala", d, "cve-1", "high")).isZero();
            assertThat(out.toString()).contains("SEGNALATA CVE-1");
            assertThat(esegui(env, "stato", a)).isZero();
            assertThat(out.toString()).startsWith("COLPITO high").contains("percorso: " + a + " → " + d);
            assertThat(esegui(env, "ritira", d, "CVE-1")).isZero();
            assertThat(esegui(env, "stato", a)).isZero();
            assertThat(out.toString()).startsWith("INTEGRO").contains("(ritirata)");
            assertThat(esegui(env, "verifica", a)).isZero();
            assertThat(out.toString()).startsWith("CONFORME");
            Path file = Path.of(URI.create(rif));
            byte[] b = Files.readAllBytes(file);
            b[0] ^= 1;
            Files.write(file, b);
            assertThat(esegui(env, "verifica", a)).isZero();
            assertThat(out.toString()).startsWith("NON_CONFORME");
            assertThat(esegui(env, "verifica", d)).isZero();
            assertThat(out.toString()).startsWith("NON_VERIFICABILE");
        }
    }

    @Test
    @DisplayName("CLI: uso errato con messaggio")
    void usoErrato() {
        assertThat(esegui(Map.of(), "stato")).isEqualTo(64);
        assertThat(esegui(Map.of("BEGRAPE_URL_NODO", "http://127.0.0.1:1"), "boh", "x")).isEqualTo(64);
        assertThat(esegui(Map.of(), "segnala", "pkg:maven/x/a@1")).isEqualTo(64);
        assertThat(esegui(Map.of(), "ritira", "pkg:maven/x/a@1")).isEqualTo(64);
    }
}
