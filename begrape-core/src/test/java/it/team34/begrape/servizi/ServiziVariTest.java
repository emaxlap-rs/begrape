package it.team34.begrape.servizi;

import it.team34.begrape.dominio.EsitoVerifica;
import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.dominio.RichiestaRegistrazione;
import it.team34.begrape.dominio.Ruolo;
import it.team34.begrape.errori.AccountNonAutorizzatoException;
import it.team34.begrape.errori.BeGrapeException;
import it.team34.begrape.testkit.ArchivioInMemoria;
import it.team34.begrape.testkit.ClientRegistroInMemoria;
import it.team34.begrape.testkit.ScannerFinto;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static it.team34.begrape.servizi.Grafi.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ServiziVariTest {

    private final ArchivioInMemoria archivio = new ArchivioInMemoria();
    private final ClientRegistroInMemoria registro = registro().comeAccount(REG);

    private String registraProgetto(byte[] file) {
        return new ServizioRegistrazione(registro, archivio, s -> { }).registraSbom(catena(), Optional.of(file))
                .riferimentoProgetto().orElseThrow();
    }

    @Test
    @Tag("rf-11_01")
    @DisplayName("rf-11_01 SBOM integra: conforme")
    void conforme() {
        registraProgetto("sbom".getBytes());
        var r = new ServizioVerificaIntegrita(registro, archivio).verifica(A);
        assertThat(r.esito()).isEqualTo(EsitoVerifica.CONFORME);
        assertThat(r.hashAtteso()).isEqualTo(r.hashCalcolato());
        assertThat(r.dataRegistrazione()).isPresent();
    }

    @Test
    @Tag("rf-11_01")
    @Tag("rf-11_02")
    @DisplayName("rf-11_01 rf-11_02 SBOM alterata: non conforme")
    void nonConforme() {
        String rif = registraProgetto("sbom".getBytes());
        archivio.altera(rif);
        var r = new ServizioVerificaIntegrita(registro, archivio).verifica(A);
        assertThat(r.esito()).isEqualTo(EsitoVerifica.NON_CONFORME);
        assertThat(r.hashAtteso()).isNotEqualTo(r.hashCalcolato());
    }

    @Test
    @Tag("rf-11_02")
    @DisplayName("rf-11_02 non registrato, senza SBOM o archivio irraggiungibile: non verificabile")
    void nonVerificabile() {
        registraProgetto("sbom".getBytes());
        var servizio = new ServizioVerificaIntegrita(registro, archivio);
        assertThat(servizio.verifica("pkg:maven/x/no@1").esito()).isEqualTo(EsitoVerifica.NON_VERIFICABILE);
        assertThat(servizio.verifica(D).esito()).isEqualTo(EsitoVerifica.NON_VERIFICABILE);
        archivio.rendiIrraggiungibile();
        var r = servizio.verifica(A);
        assertThat(r.esito()).isEqualTo(EsitoVerifica.NON_VERIFICABILE);
        assertThat(r.motivo()).contains("non recuperabile");
    }

    @Test
    @Tag("rf-14_01")
    @DisplayName("rf-14_01 la riscansione segnala solo le vulnerabilità nuove dei componenti registrati")
    void riscansione() {
        registraProgetto("x".getBytes());
        registro.comeAccount(SEG);
        new ServizioSegnalazione(registro).segnala(C, "CVE-2", Gravita.HIGH);
        ScannerFinto scanner = new ScannerFinto()
                .con(D, "CVE-1", Gravita.CRITICAL)
                .con(C, "CVE-2", Gravita.HIGH)
                .con(B, "CVE-3", Gravita.NEGLIGIBLE)
                .con(B, "X".repeat(40), Gravita.HIGH);
        List<String> avvisi = new ArrayList<>();
        var riepilogo = new ServizioRiscansione(registro, scanner, avvisi::add).esegui();
        assertThat(riepilogo.componenti()).isEqualTo(4);
        assertThat(riepilogo.nuoveSegnalazioni()).isEqualTo(1);
        assertThat(riepilogo.giaPresenti()).isEqualTo(1);
        assertThat(riepilogo.ignorate()).isEqualTo(1);
        assertThat(riepilogo.errori()).isEqualTo(1);
        assertThat(registro.segnalataAttiva(D, "CVE-1")).isTrue();
        assertThat(scanner.ultimaSbom().purl()).containsExactlyInAnyOrder(A, B, C, D);
    }

    @Test
    @Tag("rf-14_01")
    @DisplayName("rf-14_01 senza scanner la riscansione si interrompe con causa e azione")
    void riscansioneSenzaScanner() {
        assertThatThrownBy(() -> new ServizioRiscansione(registro, new ScannerFinto().assente(), s -> { }).esegui())
                .isInstanceOf(BeGrapeException.class).hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rf-13_01")
    @Tag("rf-13_02")
    @Tag("rf-13_03")
    @Tag("rf-13_05")
    @DisplayName("rf-13_01 rf-13_02 rf-13_03 rf-13_05 ruoli: concessione, revoca, solo amministratore, dati intatti")
    void ruoli() {
        registro.comeAccount(ClientRegistroInMemoria.AMMINISTRATORE);
        var ruoli = new ServizioRuoli(registro);
        ruoli.concedi(Ruolo.REGISTRANTE, "0xnuovo");
        assertThat(registro.haRuolo(Ruolo.REGISTRANTE, "0xnuovo")).isTrue();
        registro.comeAccount("0xnuovo").registra(RichiestaRegistrazione.dipendenza(D, "", List.of()));
        registro.comeAccount(ClientRegistroInMemoria.AMMINISTRATORE);
        ruoli.revoca(Ruolo.REGISTRANTE, "0xnuovo");
        assertThat(registro.haRuolo(Ruolo.REGISTRANTE, "0xnuovo")).isFalse();
        assertThat(registro.componente(D).orElseThrow().registrante()).isEqualTo("0xnuovo");
        registro.comeAccount(REG);
        assertThatThrownBy(() -> ruoli.concedi(Ruolo.SEGNALATORE, REG)).isInstanceOf(AccountNonAutorizzatoException.class);
    }
}
