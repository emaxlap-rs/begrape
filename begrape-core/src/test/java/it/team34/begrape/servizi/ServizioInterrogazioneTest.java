package it.team34.begrape.servizi;

import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.dominio.RichiestaRegistrazione;
import it.team34.begrape.dominio.StatoSicurezza;
import it.team34.begrape.dominio.StatoSicurezza.Stato;
import it.team34.begrape.testkit.ClientRegistroInMemoria;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;

import static it.team34.begrape.servizi.Grafi.*;
import static org.assertj.core.api.Assertions.assertThat;

class ServizioInterrogazioneTest {

    private final ClientRegistroInMemoria registro = catenaRegistrata();
    private final ServizioInterrogazione servizio = new ServizioInterrogazione(registro);

    private void segnala(String purl, String id, Gravita g) {
        registro.comeAccount(SEG);
        new ServizioSegnalazione(registro).segnala(purl, id, g);
    }

    @Test
    @Tag("rf-07_01")
    @Tag("rf-06_01")
    @DisplayName("rf-07_01 rf-06_01 dati di registrazione dal purl")
    void datiDiRegistrazione() {
        var a = servizio.componente(A).orElseThrow();
        assertThat(a.purl()).isEqualTo(A);
        assertThat(a.registrante()).isEqualTo(REG);
        assertThat(a.licenza()).isEqualTo("Apache-2.0");
        assertThat(a.dataRegistrazione()).isNotNull();
        assertThat(a.dipendenze()).containsExactly(B);
    }

    @Test
    @Tag("rf-07_02")
    @Tag("rf-07_04")
    @DisplayName("rf-07_02 rf-07_04 dipendenze e dipendenti diretti")
    void diretti() {
        assertThat(servizio.dipendenzeDirette(B)).containsExactly(C);
        assertThat(servizio.dipendentiDiretti(B)).containsExactly(A);
    }

    @Test
    @Tag("rf-07_03")
    @Tag("rf-07_05")
    @DisplayName("rf-07_03 rf-07_05 chiusure transitive: tutte e sole, una volta, radice esclusa")
    void transitive() {
        // diamante: E dipende da B e da C' che dipende a sua volta da D
        String e = "pkg:maven/x/e@1.0.0";
        String c2 = "pkg:maven/x/c2@1.0.0";
        registro.comeAccount(REG);
        registro.registra(RichiestaRegistrazione.dipendenza(c2, "", List.of(D)));
        registro.registra(RichiestaRegistrazione.dipendenza(e, "", List.of(B, c2)));
        assertThat(servizio.dipendenzeTransitive(e)).containsExactlyInAnyOrder(B, C, D, c2);
        assertThat(servizio.dipendentiTransitivi(D)).containsExactlyInAnyOrder(C, B, A, c2, e);
        assertThat(servizio.dipendenzeTransitive(D)).isEmpty();
    }

    @Test
    @Tag("rf-07_06")
    @DisplayName("rf-07_06 componente non registrato")
    void nonRegistrato() {
        StatoSicurezza s = servizio.statoSicurezza("pkg:maven/x/ignoto@1.0.0");
        assertThat(s.stato()).isEqualTo(Stato.NON_REGISTRATO);
        assertThat(s.registrato()).isFalse();
        assertThat(servizio.componente("pkg:maven/x/ignoto@1.0.0")).isEmpty();
    }

    @Test
    @Tag("rf-07_07")
    @DisplayName("rf-07_07 le letture non richiedono credenziali e non scrivono")
    void lettureSenzaCredenziali() {
        int prima = registro.transazioni();
        registro.comeAccount(null);
        servizio.statoSicurezza(A);
        servizio.dipendenzeTransitive(A);
        servizio.dipendentiTransitivi(D);
        assertThat(registro.transazioni()).isEqualTo(prima);
    }

    @Test
    @Tag("rf-02_01")
    @DisplayName("rf-02_01 componente registrato senza segnalazioni: integro")
    void integro() {
        StatoSicurezza s = servizio.statoSicurezza(A);
        assertThat(s.stato()).isEqualTo(Stato.INTEGRO);
        assertThat(s.gravitaEfficace()).isEmpty();
    }

    @Test
    @Tag("rf-08_02")
    @Tag("rf-08_03")
    @Tag("rf-10_01")
    @DisplayName("rf-08_02 rf-08_03 rf-10_01 segnalato vulnerabile, dipendenti colpiti con origine e percorso")
    void vulnerabileEColpito() {
        segnala(D, "CVE-2026-0001", Gravita.HIGH);
        StatoSicurezza d = servizio.statoSicurezza(D);
        assertThat(d.stato()).isEqualTo(Stato.VULNERABILE);
        StatoSicurezza a = servizio.statoSicurezza(A);
        assertThat(a.stato()).isEqualTo(Stato.COLPITO);
        assertThat(a.gravitaEfficace()).contains(Gravita.HIGH);
        var voce = a.voci().get(0);
        assertThat(voce.origine()).isEqualTo(D);
        assertThat(voce.percorso()).containsExactly(A, B, C, D);
        assertThat(voce.segnalazione().segnalatore()).isEqualTo(SEG);
        assertThat(voce.segnalazione().idVulnerabilita()).isEqualTo("CVE-2026-0001");
        assertThat(voce.segnalazione().data()).isNotNull();
    }

    @Test
    @Tag("rf-08_09")
    @DisplayName("rf-08_09 un componente registrato dopo la segnalazione risulta colpito")
    void registratoDopo() {
        segnala(D, "CVE-2026-0001", Gravita.MEDIUM);
        registro.comeAccount(REG);
        String nuovo = "pkg:maven/x/nuovo@1.0.0";
        registro.registra(RichiestaRegistrazione.dipendenza(nuovo, "", List.of(A)));
        assertThat(servizio.statoSicurezza(nuovo).stato()).isEqualTo(Stato.COLPITO);
    }

    @Test
    @Tag("rf-08_10")
    @Tag("rf-10_01")
    @DisplayName("rf-08_10 rf-10_01 una segnalazione ritirata resta visibile ma non conta")
    void ritirata() {
        segnala(D, "CVE-2026-0001", Gravita.CRITICAL);
        segnala(C, "CVE-2026-0002", Gravita.LOW);
        registro.comeAccount(SEG);
        new ServizioSegnalazione(registro).ritira(D, "cve-2026-0001");
        StatoSicurezza a = servizio.statoSicurezza(A);
        assertThat(a.stato()).isEqualTo(Stato.COLPITO);
        assertThat(a.gravitaEfficace()).contains(Gravita.LOW);
        assertThat(a.voci()).hasSize(2).anyMatch(v -> v.segnalazione().ritirata() && v.segnalazione().dataRitiro().isPresent());
        assertThat(servizio.statoSicurezza(D).stato()).isEqualTo(Stato.INTEGRO);
    }

    @Test
    @DisplayName("Stato di più componenti in una chiamata, con lettura unica delle segnalazioni")
    void piuComponenti() {
        segnala(C, "CVE-2026-0003", Gravita.MEDIUM);
        var stati = servizio.statoSicurezza(List.of(A, B, C, D, "pkg:maven/x/ignoto@1"));
        assertThat(stati.get(A).stato()).isEqualTo(Stato.COLPITO);
        assertThat(stati.get(C).stato()).isEqualTo(Stato.VULNERABILE);
        assertThat(stati.get(D).stato()).isEqualTo(Stato.INTEGRO);
        assertThat(stati.get("pkg:maven/x/ignoto@1").stato()).isEqualTo(Stato.NON_REGISTRATO);
    }
}
