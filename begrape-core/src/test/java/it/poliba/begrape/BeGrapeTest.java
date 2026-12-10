package it.poliba.begrape;

import it.poliba.begrape.archivio.ArchivioFileSystem;
import it.poliba.begrape.archivio.ArchivioIpfs;
import it.poliba.begrape.dominio.Alert;
import it.poliba.begrape.dominio.DocumentoSbom;
import it.poliba.begrape.dominio.EsitoVerifica;
import it.poliba.begrape.dominio.Gravita;
import it.poliba.begrape.dominio.RichiestaRegistrazione;
import it.poliba.begrape.dominio.Ruolo;
import it.poliba.begrape.dominio.StatoSicurezza.Stato;
import it.poliba.begrape.errori.CredenzialiMancantiException;
import it.poliba.begrape.registro.ClientRegistroWeb3j;
import it.poliba.begrape.testkit.ArchivioInMemoria;
import it.poliba.begrape.testkit.ClientRegistroInMemoria;
import it.poliba.begrape.testkit.NodoAnvil;
import it.poliba.begrape.testkit.ScannerFinto;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.web3j.utils.Numeric;

import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class BeGrapeTest {

    static final String D = "pkg:maven/x/d@1.0.0";
    static final String A = "pkg:maven/x/a@1.0.0";

    @TempDir
    Path dir;

    @Test
    @Tag("rf-05_01")
    @Tag("rnf-17")
    @Tag("rnf-18")
    @DisplayName("rf-05_01 rnf-17 rnf-18 la facciata espone tutti i servizi su porte sostituibili")
    void facciataConFake() {
        var registro = new ClientRegistroInMemoria().conRuolo(Ruolo.REGISTRANTE, "0xr").conRuolo(Ruolo.SEGNALATORE, "0xs");
        var archivio = new ArchivioInMemoria();
        var scanner = new ScannerFinto().con(D, "CVE-1", Gravita.HIGH);
        List<String> avvisi = new ArrayList<>();
        try (BeGrape bg = BeGrape.builder().registro(registro).archivio(archivio).scanner(scanner).avvisi(avvisi::add).build()) {
            assertThat(bg.registroDisponibile()).isTrue();
            registro.comeAccount("0xr");
            bg.registra(RichiestaRegistrazione.dipendenza(D, "MIT", List.of()));
            var sbom = new DocumentoSbom(Optional.of(A), Map.of(A, "MIT", D, "MIT"), Map.of(A, List.of(D)));
            bg.registraSbom(sbom, Optional.of("{}".getBytes()));
            assertThat(bg.componente(A)).isPresent();
            assertThat(bg.dipendenzeDirette(A)).containsExactly(D);
            assertThat(bg.dipendenzeTransitive(A)).containsExactly(D);
            assertThat(bg.dipendentiDiretti(D)).containsExactly(A);
            assertThat(bg.dipendentiTransitivi(D)).containsExactly(A);
            assertThat(bg.verificaIntegrita(A).esito()).isEqualTo(EsitoVerifica.CONFORME);

            registro.comeAccount("0xs");
            List<Alert> ricevuti = new ArrayList<>();
            try (var s = bg.sottoscrivi(Set.of(A), ricevuti::add)) {
                assertThat(bg.riscansiona().nuoveSegnalazioni()).isEqualTo(1);
            }
            assertThat(ricevuti).singleElement().extracting(Alert::origine).isEqualTo(D);
            assertThat(bg.segnalataAttiva(D, "cve-1")).isTrue();
            assertThat(bg.statoSicurezza(A).stato()).isEqualTo(Stato.COLPITO);
            assertThat(bg.statoSicurezza(List.of(A, D))).hasSize(2);
            bg.ritira(D, "CVE-1");
            bg.segnala(D, "CVE-1", Gravita.LOW);

            registro.comeAccount(ClientRegistroInMemoria.AMMINISTRATORE);
            bg.concediRuolo(Ruolo.SEGNALATORE, "0xaltro");
            bg.revocaRuolo(Ruolo.SEGNALATORE, "0xaltro");
            assertThat(registro.haRuolo(Ruolo.SEGNALATORE, "0xaltro")).isFalse();
        }
    }

    @Test
    @DisplayName("L'archivio si sceglie dall'URL: file: o API IPFS")
    void archivioDaUrl() {
        assertThat(BeGrape.archivioDa(dir.toUri().toString(), Duration.ofSeconds(1))).isInstanceOf(ArchivioFileSystem.class);
        assertThat(BeGrape.archivioDa("http://127.0.0.1:5001", Duration.ofSeconds(1))).isInstanceOf(ArchivioIpfs.class);
    }

    /** rf-05_02: la libreria si usa da un main qualsiasi, senza Maven. */
    static final class ProgrammaSemplice {
        static Stato main(String url, String indirizzo, String chiave, Path archivio) {
            try (BeGrape bg = BeGrape.builder().urlNodo(url).indirizzoRegistro(indirizzo).credenziali(Optional.of(chiave))
                    .archivio(new ArchivioFileSystem(archivio)).build()) {
                bg.concediRuolo(Ruolo.REGISTRANTE, NodoAnvil.account(0).getAddress());
                bg.concediRuolo(Ruolo.SEGNALATORE, NodoAnvil.account(0).getAddress());
                bg.registra(RichiestaRegistrazione.dipendenza(D, "MIT", List.of()));
                bg.registra(RichiestaRegistrazione.dipendenza(A, "MIT", List.of(D)));
                bg.segnala(D, "CVE-2026-1", Gravita.HIGH);
                return bg.statoSicurezza(A).stato();
            }
        }
    }

    @Test
    @Tag("rf-05_02")
    @Tag("rf-04_05")
    @DisplayName("rf-05_02 rf-04_05 uso da un main senza Maven contro Anvil; senza credenziali solo letture")
    void senzaMaven() {
        try (NodoAnvil nodo = NodoAnvil.avvia()) {
            var admin = NodoAnvil.account(0);
            String indirizzo = ClientRegistroWeb3j.distribuisci(nodo.url(), admin, Duration.ofSeconds(30));
            String chiave = Numeric.toHexStringWithPrefixZeroPadded(admin.getEcKeyPair().getPrivateKey(), 64);
            assertThat(ProgrammaSemplice.main(nodo.url(), indirizzo, chiave, dir)).isEqualTo(Stato.COLPITO);
            try (BeGrape lettore = BeGrape.builder().urlNodo(nodo.url()).indirizzoRegistro(indirizzo).build()) {
                assertThat(lettore.statoSicurezza(A).stato()).isEqualTo(Stato.COLPITO);
                assertThatThrownBy(() -> lettore.segnala(A, "CVE-2", Gravita.LOW)).isInstanceOf(CredenzialiMancantiException.class);
            }
        }
    }
}
