package it.poliba.begrape.plugin;

import it.poliba.begrape.dominio.Gravita;
import it.poliba.begrape.dominio.RichiestaRegistrazione;
import it.poliba.begrape.dominio.Ruolo;
import it.poliba.begrape.porte.ArchivioSbom;
import it.poliba.begrape.porte.ClientRegistro;
import it.poliba.begrape.porte.Scanner;
import it.poliba.begrape.testkit.ArchivioInMemoria;
import it.poliba.begrape.testkit.ClientRegistroInMemoria;
import it.poliba.begrape.testkit.ScannerFinto;
import org.apache.maven.plugin.MojoExecutionException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RiscansionaMojoTest {

    static final String LOG = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar";
    static final String CHIAVE = "5e".repeat(32); // fittizia, generata per il test

    final ClientRegistroInMemoria registro = new ClientRegistroInMemoria()
            .conRuolo(Ruolo.REGISTRANTE, "0xr").conRuolo(Ruolo.SEGNALATORE, "0xs");
    final ScannerFinto scanner = new ScannerFinto().con(LOG, "CVE-2021-44228", Gravita.CRITICAL);

    RiscansionaMojo mojo(Map<String, String> ambiente) {
        var m = new RiscansionaMojo();
        m.ambiente = ambiente;
        m.fabbrica = new Fabbrica() {
            public ClientRegistro registro(Optional<String> chiave) {
                return registro.vista(chiave.isPresent() ? "0xs" : null);
            }

            public ArchivioSbom archivio() {
                return new ArchivioInMemoria();
            }

            public Scanner scanner() {
                return scanner;
            }
        };
        return m;
    }

    @Test
    @Tag("rf-14_01")
    @DisplayName("rf-14_01 il goal riscansiona segnala le nuove vulnerabilità dei componenti registrati, senza progetto")
    void riscansiona() throws Exception {
        registro.comeAccount("0xr").registra(RichiestaRegistrazione.dipendenza(LOG, "", List.of()));
        mojo(Map.of("BEGRAPE_CHIAVE_SEGNALATORE", CHIAVE)).execute();
        assertThat(registro.segnalataAttiva(LOG, "CVE-2021-44228")).isTrue();
        mojo(Map.of("BEGRAPE_CHIAVE_SEGNALATORE", CHIAVE)).execute(); // idempotente
        assertThat(registro.segnalazioni(LOG)).hasSize(1);
    }

    @Test
    @Tag("rf-04_03")
    @DisplayName("rf-04_03 senza chiave del segnalatore: errore che nomina il parametro")
    void senzaChiave() {
        assertThatThrownBy(() -> mojo(Map.of()).execute()).isInstanceOf(MojoExecutionException.class)
                .hasMessageContaining("begrape.fileChiaveSegnalatore").hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rf-04_04")
    @DisplayName("rf-04_04 registro irraggiungibile: errore con causa e azione")
    void irraggiungibile() {
        registro.irraggiungibile();
        assertThatThrownBy(() -> mojo(Map.of("BEGRAPE_CHIAVE_SEGNALATORE", CHIAVE)).execute())
                .isInstanceOf(MojoExecutionException.class).hasMessageContaining("non risponde");
    }
}
