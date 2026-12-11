package it.team34.begrape.registro;

import it.team34.begrape.dominio.Alert;
import it.team34.begrape.dominio.Componente;
import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.dominio.RichiestaRegistrazione;
import it.team34.begrape.dominio.Ruolo;
import it.team34.begrape.errori.AccountNonAutorizzatoException;
import it.team34.begrape.errori.ComponenteGiaRegistratoException;
import it.team34.begrape.errori.ComponenteNonRegistratoException;
import it.team34.begrape.errori.CredenzialiMancantiException;
import it.team34.begrape.errori.DipendenzaNonRegistrataException;
import it.team34.begrape.errori.SegnalazioneNonAttivaException;
import it.team34.begrape.errori.VulnerabilitaGiaSegnalataException;
import it.team34.begrape.testkit.NodoAnvil;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.web3j.crypto.Credentials;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/** Client web3j contro un Anvil reale (processo locale o BEGRAPE_URL_NODO). */
class ClientRegistroWeb3jTest {

    static final Duration T = Duration.ofSeconds(30);
    static NodoAnvil nodo;
    static String indirizzo;
    static Credentials admin = NodoAnvil.account(0);
    static Credentials registrante = NodoAnvil.account(1);
    static Credentials segnalatore = NodoAnvil.account(2);
    static ClientRegistroWeb3j comeAdmin;
    static ClientRegistroWeb3j comeRegistrante;
    static ClientRegistroWeb3j comeSegnalatore;
    static ClientRegistroWeb3j lettore;

    // purl unici per esecuzione: con un nodo esterno condiviso il registro è comunque nuovo a ogni classe
    static final String D = "pkg:maven/it.test/d@1.0.0";
    static final String C = "pkg:maven/it.test/c@1.0.0";
    static final String B = "pkg:maven/it.test/b@1.0.0";
    static final String A = "pkg:maven/it.test/a@1.0.0";

    @BeforeAll
    static void avvia() {
        nodo = NodoAnvil.avvia();
        indirizzo = ClientRegistroWeb3j.distribuisci(nodo.url(), admin, T);
        comeAdmin = new ClientRegistroWeb3j(nodo.url(), indirizzo, Optional.of(admin), T);
        comeAdmin.concediRuolo(Ruolo.REGISTRANTE, registrante.getAddress());
        comeAdmin.concediRuolo(Ruolo.SEGNALATORE, segnalatore.getAddress());
        comeRegistrante = new ClientRegistroWeb3j(nodo.url(), indirizzo, Optional.of(registrante), T);
        comeSegnalatore = new ClientRegistroWeb3j(nodo.url(), indirizzo, Optional.of(segnalatore), T);
        lettore = new ClientRegistroWeb3j(nodo.url(), indirizzo, Optional.empty(), T);
        int n = comeRegistrante.registraBatch(List.of(
                RichiestaRegistrazione.dipendenza(D, "MIT", List.of()),
                RichiestaRegistrazione.dipendenza(C, "MIT", List.of(D)),
                RichiestaRegistrazione.dipendenza(B, "MIT", List.of(C))));
        assertThat(n).isEqualTo(3);
        comeRegistrante.registra(new RichiestaRegistrazione(A, "Apache-2.0", Optional.of("ab".repeat(32)),
                Optional.of("ipfs://bafyprova"), List.of(B)));
    }

    @AfterAll
    static void ferma() {
        for (var c : new ClientRegistroWeb3j[]{comeAdmin, comeRegistrante, comeSegnalatore, lettore}) {
            if (c != null) {
                c.close();
            }
        }
        if (nodo != null) {
            nodo.close();
        }
    }

    @Test
    @Tag("rf-06_01")
    @Tag("rf-07_01")
    @Tag("rf-06_06")
    @DisplayName("rf-06_01 rf-07_01 rf-06_06 dati di registrazione letti dal contratto e dai log")
    void componente() {
        Componente a = lettore.componente(A).orElseThrow();
        assertThat(a.licenza()).isEqualTo("Apache-2.0");
        assertThat(a.registrante()).isEqualToIgnoringCase(registrante.getAddress());
        assertThat(a.hashSbom()).contains("ab".repeat(32));
        assertThat(a.riferimentoSbom()).contains("ipfs://bafyprova");
        assertThat(a.dipendenze()).containsExactly(B);
        assertThat(a.dataRegistrazione()).isAfter(java.time.Instant.EPOCH);
        Componente d = lettore.componente(D).orElseThrow();
        assertThat(d.hashSbom()).isEmpty();
        assertThat(d.riferimentoSbom()).isEmpty();
    }

    @Test
    @Tag("rf-07_06")
    @Tag("rf-07_07")
    @Tag("rf-07_04")
    @DisplayName("rf-07_04 rf-07_06 rf-07_07 letture senza credenziali")
    void letture() {
        assertThat(lettore.disponibile()).isTrue();
        assertThat(lettore.componente("pkg:maven/x/ignoto@1")).isEmpty();
        assertThat(lettore.dipendenzeDirette("pkg:maven/x/ignoto@1")).isEmpty();
        assertThat(lettore.dipendenzeDirette(B)).containsExactly(C);
        assertThat(lettore.dipendentiDiretti(D)).containsExactly(C);
        assertThat(lettore.numeroComponenti()).isGreaterThanOrEqualTo(4);
        assertThat(lettore.purlAllIndice(0)).isEqualTo(D);
    }

    @Test
    @Tag("rf-04_05")
    @DisplayName("rf-04_05 senza credenziali ogni scrittura è rifiutata prima di contattare il nodo")
    void senzaCredenziali() {
        assertThatThrownBy(() -> lettore.registra(RichiestaRegistrazione.dipendenza("pkg:maven/x/y@1", "", List.of())))
                .isInstanceOf(CredenzialiMancantiException.class).hasMessageContaining("Azione:");
        assertThatThrownBy(() -> lettore.segnala(D, "CVE-1", Gravita.HIGH)).isInstanceOf(CredenzialiMancantiException.class);
        assertThatThrownBy(() -> lettore.registraBatch(List.of(RichiestaRegistrazione.dipendenza("pkg:maven/x/y@1", "", List.of()))))
                .isInstanceOf(CredenzialiMancantiException.class);
        assertThat(lettore.registraBatch(List.of())).isZero();
    }

    @Test
    @Tag("rf-06_02")
    @Tag("rf-06_03")
    @Tag("rf-06_07")
    @Tag("rf-05_03")
    @DisplayName("rf-05_03 rf-06_02 rf-06_03 rf-06_07 rifiuti del registro come eccezioni, batch idempotente")
    void rifiuti() {
        assertThatThrownBy(() -> comeRegistrante.registra(RichiestaRegistrazione.dipendenza(D, "MIT", List.of())))
                .isInstanceOf(ComponenteGiaRegistratoException.class).hasMessageContaining(D);
        assertThatThrownBy(() -> comeRegistrante.registraBatch(List.of(
                RichiestaRegistrazione.dipendenza("pkg:maven/x/nuovo@1", "", List.of("pkg:maven/x/manca@1")))))
                .isInstanceOf(DipendenzaNonRegistrataException.class).hasMessageContaining("pkg:maven/x/manca@1");
        assertThat(comeRegistrante.registraBatch(List.of(RichiestaRegistrazione.dipendenza(D, "MIT", List.of())))).isZero();
        assertThatThrownBy(() -> comeSegnalatore.registra(RichiestaRegistrazione.dipendenza("pkg:maven/x/z@1", "", List.of())))
                .isInstanceOf(AccountNonAutorizzatoException.class).hasMessageContaining("REGISTRANT_ROLE");
        assertThatThrownBy(() -> comeSegnalatore.segnala("pkg:maven/x/ignoto@1", "CVE-1", Gravita.HIGH))
                .isInstanceOf(ComponenteNonRegistratoException.class);
        assertThatThrownBy(() -> comeRegistrante.concediRuolo(Ruolo.SEGNALATORE, registrante.getAddress()))
                .isInstanceOf(AccountNonAutorizzatoException.class).hasMessageContaining("DEFAULT_ADMIN_ROLE");
    }

    @Test
    @Tag("rf-08_01")
    @Tag("rf-08_04")
    @Tag("rf-08_07")
    @Tag("rf-08_10")
    @Tag("rf-09_01")
    @Tag("rf-09_02")
    @DisplayName("rf-08_* rf-09_* segnalazione, alert con origine e gravità, doppia segnalazione, ritiro")
    void segnalazioneEAlert() {
        List<Alert> ricevuti = new CopyOnWriteArrayList<>();
        try (var s = lettore.sottoscrivi(Set.of(A, C), ricevuti::add)) {
            comeSegnalatore.segnala(D, "CVE-2021-44228", Gravita.CRITICAL);
            await().atMost(Duration.ofSeconds(10)).until(() -> ricevuti.size() == 2);
        }
        assertThat(ricevuti).extracting(Alert::colpito).containsExactlyInAnyOrder(A, C);
        assertThat(ricevuti).allSatisfy(a -> {
            assertThat(a.origine()).isEqualTo(D);
            assertThat(a.idVulnerabilita()).isEqualTo("CVE-2021-44228");
            assertThat(a.gravita()).isEqualTo(Gravita.CRITICAL);
            assertThat(a.hashTransazione()).startsWith("0x");
            assertThat(a.blocco()).isPositive();
        });
        assertThat(lettore.segnalataAttiva(D, "CVE-2021-44228")).isTrue();
        assertThatThrownBy(() -> comeSegnalatore.segnala(D, "CVE-2021-44228", Gravita.HIGH))
                .isInstanceOf(VulnerabilitaGiaSegnalataException.class).hasMessageContaining(D);
        assertThatThrownBy(() -> comeAdmin.ritira(D, "CVE-2021-44228")).isInstanceOf(AccountNonAutorizzatoException.class);
        comeSegnalatore.ritira(D, "CVE-2021-44228");
        var s = lettore.segnalazioni(D);
        assertThat(s).singleElement().satisfies(x -> {
            assertThat(x.ritirata()).isTrue();
            assertThat(x.dataRitiro()).isPresent();
            assertThat(x.gravita()).isEqualTo(Gravita.CRITICAL);
            assertThat(x.segnalatore()).isEqualToIgnoringCase(segnalatore.getAddress());
        });
        assertThatThrownBy(() -> comeSegnalatore.ritira(D, "CVE-2021-44228")).isInstanceOf(SegnalazioneNonAttivaException.class);
    }

    @Test
    @Tag("rf-13_01")
    @Tag("rf-13_02")
    @DisplayName("rf-13_01 rf-13_02 concessione e revoca da parte dell'amministratore")
    void ruoli() {
        Credentials altro = NodoAnvil.account(3);
        comeAdmin.concediRuolo(Ruolo.REGISTRANTE, altro.getAddress());
        try (var c = new ClientRegistroWeb3j(nodo.url(), indirizzo, Optional.of(altro), T)) {
            c.registra(RichiestaRegistrazione.dipendenza("pkg:maven/x/da-altro@1", "", List.of()));
            comeAdmin.revocaRuolo(Ruolo.REGISTRANTE, altro.getAddress());
            assertThatThrownBy(() -> c.registra(RichiestaRegistrazione.dipendenza("pkg:maven/x/da-altro@2", "", List.of())))
                    .isInstanceOf(AccountNonAutorizzatoException.class);
        }
        assertThat(lettore.componente("pkg:maven/x/da-altro@1")).isPresent();
    }

    @Test
    @Tag("rnf-06")
    @Tag("rf-04_04")
    @DisplayName("rf-04_04 rnf-06 nodo irraggiungibile: disponibile() è falso entro il timeout")
    void irraggiungibile() {
        try (var c = new ClientRegistroWeb3j("http://127.0.0.1:1", indirizzo, Optional.empty(), Duration.ofSeconds(2))) {
            assertThat(c.disponibile()).isFalse();
            assertThatThrownBy(() -> c.componente(A)).isInstanceOf(it.team34.begrape.errori.RegistroNonRaggiungibileException.class)
                    .hasMessageContaining("Azione:");
        }
    }

    @Test
    @Tag("rnf-25")
    @DisplayName("rnf-25 un nodo con chainId diverso da 31337 viene rifiutato")
    void reteNonConsentita() throws Exception {
        int porta;
        try (var sock = new java.net.ServerSocket(0)) {
            porta = sock.getLocalPort();
        }
        Process p = new ProcessBuilder("anvil", "--port", String.valueOf(porta), "--silent", "--chain-id", "1")
                .redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        try (var c = new ClientRegistroWeb3j("http://127.0.0.1:" + porta, indirizzo, Optional.empty(), T)) {
            await().atMost(Duration.ofSeconds(10)).ignoreExceptionsInstanceOf(it.team34.begrape.errori.RegistroNonRaggiungibileException.class)
                    .untilAsserted(() -> assertThatThrownBy(c::disponibile)
                            .isInstanceOf(it.team34.begrape.errori.ReteNonConsentitaException.class)
                            .hasMessageContaining("chainId 1").hasMessageContaining("31337"));
        } finally {
            p.destroy();
        }
    }
}
