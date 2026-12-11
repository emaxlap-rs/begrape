package it.team34.begrape.servizi;

import it.team34.begrape.dominio.Alert;
import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.errori.AccountNonAutorizzatoException;
import it.team34.begrape.errori.BeGrapeException;
import it.team34.begrape.errori.ComponenteNonRegistratoException;
import it.team34.begrape.errori.CredenzialiMancantiException;
import it.team34.begrape.errori.IdentificativoNonValidoException;
import it.team34.begrape.errori.SegnalazioneNonAttivaException;
import it.team34.begrape.errori.VulnerabilitaGiaSegnalataException;
import it.team34.begrape.testkit.ClientRegistroInMemoria;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static it.team34.begrape.servizi.Grafi.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ServizioSegnalazioneTest {

    private final ClientRegistroInMemoria registro = catenaRegistrata().comeAccount(SEG);
    private final ServizioSegnalazione servizio = new ServizioSegnalazione(registro);

    @Test
    @Tag("rf-08_01")
    @DisplayName("rf-08_01 il segnalatore registra id e gravità low–critical; l'id viene normalizzato")
    void segnala() {
        servizio.segnala(D, "  cve-2021-44228 ", Gravita.CRITICAL);
        assertThat(registro.segnalazioni(D)).singleElement()
                .satisfies(s -> {
                    assertThat(s.idVulnerabilita()).isEqualTo("CVE-2021-44228");
                    assertThat(s.gravita()).isEqualTo(Gravita.CRITICAL);
                });
        assertThat(servizio.segnalataAttiva(D, "CVE-2021-44228")).isTrue();
    }

    @Test
    @Tag("rf-08_01")
    @DisplayName("rf-08_01 negligible e unknown non si segnalano")
    void gravitaNonSegnalabile() {
        assertThatThrownBy(() -> servizio.segnala(D, "CVE-1", Gravita.NEGLIGIBLE))
                .isInstanceOf(BeGrapeException.class).hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rf-08_01")
    @DisplayName("rf-08_01 un id vuoto, troppo lungo o non ASCII viene rifiutato")
    void idNonValido() {
        assertThatThrownBy(() -> servizio.segnala(D, " ", Gravita.HIGH)).isInstanceOf(IdentificativoNonValidoException.class);
        assertThatThrownBy(() -> servizio.segnala(D, "X".repeat(33), Gravita.HIGH)).isInstanceOf(IdentificativoNonValidoException.class);
        assertThatThrownBy(() -> servizio.segnala(D, "CVE-è", Gravita.HIGH)).isInstanceOf(IdentificativoNonValidoException.class);
        assertThatThrownBy(() -> ServizioSegnalazione.normalizzaId(null)).isInstanceOf(IdentificativoNonValidoException.class);
    }

    @Test
    @Tag("rf-08_01")
    @DisplayName("rf-08_01 segnalazione su componente non registrato")
    void nonRegistrato() {
        assertThatThrownBy(() -> servizio.segnala("pkg:maven/x/no@1", "CVE-1", Gravita.HIGH))
                .isInstanceOf(ComponenteNonRegistratoException.class);
    }

    @Test
    @Tag("rf-08_07")
    @DisplayName("rf-08_07 la stessa segnalazione non genera un secondo alert")
    void doppia() {
        servizio.segnala(D, "CVE-1", Gravita.HIGH);
        int alert = registro.alertEmessi().size();
        int tx = registro.transazioni();
        assertThatThrownBy(() -> servizio.segnala(D, "cve-1", Gravita.HIGH))
                .isInstanceOf(VulnerabilitaGiaSegnalataException.class);
        assertThat(registro.alertEmessi()).hasSize(alert);
        assertThat(registro.transazioni()).as("nessun gas speso").isEqualTo(tx);
    }

    @Test
    @Tag("rf-08_04")
    @Tag("rf-08_05")
    @DisplayName("rf-08_04 rf-08_05 un alert per componente, con colpito, origine, id e gravità")
    void alert() {
        servizio.segnala(D, "CVE-1", Gravita.HIGH);
        assertThat(registro.alertEmessi()).extracting(Alert::colpito).containsExactly(D, C, B, A);
        assertThat(registro.alertEmessi()).allSatisfy(a -> {
            assertThat(a.origine()).isEqualTo(D);
            assertThat(a.idVulnerabilita()).isEqualTo("CVE-1");
            assertThat(a.gravita()).isEqualTo(Gravita.HIGH);
        });
    }

    @Test
    @Tag("rf-09_01")
    @Tag("rf-09_02")
    @DisplayName("rf-09_01 rf-09_02 la sottoscrizione consegna solo gli alert dei purl richiesti")
    void sottoscrizione() {
        List<Alert> ricevuti = new ArrayList<>();
        try (var s = servizio.sottoscrivi(Set.of(A, C), ricevuti::add)) {
            servizio.segnala(D, "CVE-1", Gravita.MEDIUM);
        }
        assertThat(ricevuti).extracting(Alert::colpito).containsExactly(C, A);
        servizio.segnala(D, "CVE-2", Gravita.MEDIUM);
        assertThat(ricevuti).hasSize(2);
    }

    @Test
    @Tag("rf-08_10")
    @DisplayName("rf-08_10 ritiro solo da parte del segnalatore originale; poi si può segnalare di nuovo")
    void ritiro() {
        servizio.segnala(D, "CVE-1", Gravita.HIGH);
        registro.comeAccount(SEG2);
        assertThatThrownBy(() -> servizio.ritira(D, "CVE-1")).isInstanceOf(AccountNonAutorizzatoException.class);
        registro.comeAccount(SEG);
        servizio.ritira(D, "CVE-1");
        assertThat(servizio.segnalataAttiva(D, "CVE-1")).isFalse();
        assertThatThrownBy(() -> servizio.ritira(D, "CVE-1")).isInstanceOf(SegnalazioneNonAttivaException.class);
        registro.comeAccount(SEG2);
        servizio.segnala(D, "CVE-1", Gravita.LOW);
        assertThat(registro.segnalazioni(D)).singleElement().satisfies(s -> assertThat(s.segnalatore()).isEqualTo(SEG2));
    }

    @Test
    @Tag("rf-12_02")
    @DisplayName("rf-12_02 senza ruolo di segnalatore la segnalazione è rifiutata")
    void senzaRuolo() {
        registro.comeAccount(REG);
        assertThatThrownBy(() -> servizio.segnala(D, "CVE-1", Gravita.HIGH))
                .isInstanceOf(AccountNonAutorizzatoException.class).hasMessageContaining("REPORTER_ROLE");
        registro.comeAccount(null);
        assertThatThrownBy(() -> servizio.segnala(D, "CVE-1", Gravita.HIGH)).isInstanceOf(CredenzialiMancantiException.class);
    }
}
