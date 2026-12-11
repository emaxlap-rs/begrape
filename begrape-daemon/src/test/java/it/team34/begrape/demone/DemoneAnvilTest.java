package it.team34.begrape.demone;

import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.dominio.RichiestaRegistrazione;
import it.team34.begrape.dominio.Ruolo;
import it.team34.begrape.registro.ClientRegistroWeb3j;
import it.team34.begrape.testkit.NodoAnvil;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

/** Demone contro Anvil reale: catena di 4 livelli, un alert per componente (criterio UN-03). */
class DemoneAnvilTest {

    @TempDir
    Path dir;

    @Test
    @Tag("rf-09_01")
    @Tag("rf-09_02")
    @Tag("rf-09_03")
    @Tag("rf-08_03")
    @DisplayName("rf-08_03 rf-09_01 rf-09_02 rf-09_03 il demone riceve da Anvil un alert per ciascun livello della catena")
    void catena() throws Exception {
        Duration t = Duration.ofSeconds(30);
        try (NodoAnvil nodo = NodoAnvil.avvia()) {
            String indirizzo = ClientRegistroWeb3j.distribuisci(nodo.url(), NodoAnvil.account(0), t);
            List<String> livelli = List.of("pkg:maven/x/d@1", "pkg:maven/x/c@1", "pkg:maven/x/b@1", "pkg:maven/x/a@1");
            try (var admin = new ClientRegistroWeb3j(nodo.url(), indirizzo, Optional.of(NodoAnvil.account(0)), t)) {
                admin.concediRuolo(Ruolo.REGISTRANTE, NodoAnvil.account(0).getAddress());
                admin.concediRuolo(Ruolo.SEGNALATORE, NodoAnvil.account(0).getAddress());
                admin.registraBatch(List.of(RichiestaRegistrazione.dipendenza(livelli.get(0), "", List.of()),
                        RichiestaRegistrazione.dipendenza(livelli.get(1), "", List.of(livelli.get(0))),
                        RichiestaRegistrazione.dipendenza(livelli.get(2), "", List.of(livelli.get(1))),
                        RichiestaRegistrazione.dipendenza(livelli.get(3), "", List.of(livelli.get(2)))));
                Path conf = dir.resolve("demone.properties");
                Files.writeString(conf, "urlNodo=" + nodo.url() + "\nindirizzoRegistro=" + indirizzo
                        + "\npurl.osservati=" + String.join(",", livelli) + "\n");
                var out = new ByteArrayOutputStream();
                var c = ConfigurazioneDemone.leggi(conf, Map.of());
                try (var s = Principale.avvia(c, cc -> new ClientRegistroWeb3j(cc.urlNodo(), cc.indirizzoRegistro(), Optional.empty(), cc.timeout()),
                        new PrintStream(out, true), new PrintStream(new ByteArrayOutputStream()))) {
                    admin.segnala(livelli.get(0), "CVE-2026-0001", Gravita.HIGH);
                    await().atMost(Duration.ofSeconds(15)).until(() -> out.toString(StandardCharsets.UTF_8).strip().split("\n").length == 4);
                }
                String testo = out.toString(StandardCharsets.UTF_8);
                for (String l : livelli) {
                    assertThat(testo).contains("\"colpito\":\"" + l + "\"");
                }
                assertThat(testo).doesNotContain("\"gravita\":\"unknown\"").contains("\"origine\":\"pkg:maven/x/d@1\"");
            }
        }
    }
}
