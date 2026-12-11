package it.team34.begrape.servizi;

import it.team34.begrape.dominio.Componente;
import it.team34.begrape.dominio.DocumentoSbom;
import it.team34.begrape.dominio.RichiestaRegistrazione;
import it.team34.begrape.errori.AccountNonAutorizzatoException;
import it.team34.begrape.errori.ComponenteGiaRegistratoException;
import it.team34.begrape.errori.DipendenzaNonRegistrataException;
import it.team34.begrape.errori.SbomNonValidaException;
import it.team34.begrape.sbom.Impronta;
import it.team34.begrape.testkit.ArchivioInMemoria;
import it.team34.begrape.testkit.ClientRegistroInMemoria;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.IntStream;

import static it.team34.begrape.servizi.Grafi.*;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ServizioRegistrazioneTest {

    private final List<String> avvisi = new ArrayList<>();
    private final ArchivioInMemoria archivio = new ArchivioInMemoria();
    private final ClientRegistroInMemoria registro = registro().comeAccount(REG);
    private final ServizioRegistrazione servizio = new ServizioRegistrazione(registro, archivio, avvisi::add);

    @Test
    @Tag("rf-06_04")
    @DisplayName("rf-06_04 ogni componente è registrato dopo le sue dipendenze")
    void ordineTopologico() {
        servizio.registraSbom(catena(), Optional.empty());
        List<String> ordine = registro.lottiRicevuti().get(0).stream().map(RichiestaRegistrazione::purl).toList();
        assertThat(ordine).containsExactly(D, C, B);
    }

    @Test
    @Tag("rf-06_08")
    @Tag("rf-06_11")
    @DisplayName("rf-06_08 rf-06_11 senza file del progetto si registrano solo le dipendenze, senza hash né riferimento")
    void soloDipendenze() {
        var esito = servizio.registraSbom(catena(), Optional.empty());
        assertThat(esito.registrati()).isEqualTo(3);
        assertThat(registro.componente(A)).isEmpty();
        Componente d = registro.componente(D).orElseThrow();
        assertThat(d.hashSbom()).isEmpty();
        assertThat(d.riferimentoSbom()).isEmpty();
        assertThat(d.licenza()).isEqualTo("Apache-2.0");
        assertThat(archivio.numeroFile()).isZero();
    }

    @Test
    @Tag("rf-06_05")
    @Tag("rf-06_06")
    @DisplayName("rf-06_05 rf-06_06 il progetto si registra con SHA-256 e riferimento degli stessi byte archiviati")
    void progettoConHashERiferimento() {
        byte[] file = "{\"bomFormat\":\"CycloneDX\"}".getBytes();
        var esito = servizio.registraSbom(catena(), Optional.of(file));
        Componente a = registro.componente(A).orElseThrow();
        assertThat(a.hashSbom()).contains(Impronta.sha256(file));
        assertThat(a.riferimentoSbom()).isEqualTo(esito.riferimentoProgetto());
        assertThat(archivio.recupera(a.riferimentoSbom().get())).isEqualTo(file);
        assertThat(a.dipendenze()).containsExactly(B);
    }

    @Test
    @Tag("rf-06_07")
    @DisplayName("rf-06_07 ripetere la registrazione non crea duplicati")
    void ripetizione() {
        servizio.registraSbom(catena(), Optional.empty());
        var seconda = servizio.registraSbom(catena(), Optional.empty());
        assertThat(seconda.registrati()).isZero();
        assertThat(seconda.giaPresenti()).isEqualTo(3);
        assertThat(registro.numeroComponenti()).isEqualTo(3);
        assertThat(registro.dipendentiDiretti(D)).containsExactly(C);
    }

    @Test
    @Tag("rf-06_10")
    @DisplayName("rf-06_10 le versioni SNAPSHOT non si registrano e gli archi verso di loro si tolgono")
    void snapshot() {
        String snap = "pkg:maven/it.team34/lib@1.0-SNAPSHOT";
        var sbom = new DocumentoSbom(Optional.empty(), Map.of(B, "MIT", snap, "MIT"), Map.of(B, List.of(snap)));
        var esito = servizio.registraSbom(sbom, Optional.empty());
        assertThat(esito.scartati()).containsExactly(snap);
        assertThat(registro.componente(snap)).isEmpty();
        assertThat(registro.componente(B).orElseThrow().dipendenze()).isEmpty();
        assertThat(avvisi).anyMatch(a -> a.contains("SNAPSHOT")).anyMatch(a -> a.contains("arco"));
    }

    @Test
    @Tag("rnf-13")
    @DisplayName("rnf-13 i purl non validi si scartano con avviso")
    void purlNonValido() {
        var sbom = new DocumentoSbom(Optional.empty(), Map.of("non-un-purl", "MIT", D, "MIT"), Map.of());
        var esito = servizio.registraSbom(sbom, Optional.empty());
        assertThat(esito.scartati()).containsExactly("non-un-purl");
        assertThat(avvisi).anyMatch(a -> a.contains("Azione:"));
    }

    @Test
    @DisplayName("Un ciclo nel grafo è un errore della SBOM")
    void ciclo() {
        var sbom = new DocumentoSbom(Optional.empty(), Map.of(B, "", C, ""), Map.of(B, List.of(C), C, List.of(B)));
        assertThatThrownBy(() -> servizio.registraSbom(sbom, Optional.empty()))
                .isInstanceOf(SbomNonValidaException.class).hasMessageContaining("ciclo").hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rf-06_02")
    @Tag("rf-05_03")
    @DisplayName("rf-06_02 rf-05_03 la registrazione singola rifiuta un purl già presente")
    void registraSingoloGiaPresente() {
        servizio.registra(RichiestaRegistrazione.dipendenza(D, "MIT", List.of()));
        assertThatThrownBy(() -> servizio.registra(RichiestaRegistrazione.dipendenza(D, "MIT", List.of())))
                .isInstanceOf(ComponenteGiaRegistratoException.class).hasMessageContaining(D);
    }

    @Test
    @Tag("rf-06_03")
    @Tag("rf-05_03")
    @DisplayName("rf-06_03 rf-05_03 una dipendenza non registrata viene rifiutata")
    void dipendenzaMancante() {
        assertThatThrownBy(() -> servizio.registra(RichiestaRegistrazione.dipendenza(C, "MIT", List.of(D))))
                .isInstanceOf(DipendenzaNonRegistrataException.class).hasMessageContaining(D);
    }

    @Test
    @Tag("rf-12_01")
    @DisplayName("rf-12_01 senza ruolo di registrante la registrazione è rifiutata")
    void senzaRuolo() {
        registro.comeAccount("0xestraneo");
        assertThatThrownBy(() -> servizio.registraSbom(catena(), Optional.empty()))
                .isInstanceOf(AccountNonAutorizzatoException.class).hasMessageContaining("REGISTRANT_ROLE");
    }

    @Test
    @DisplayName("§6.5 i lotti restano sotto 15M di gas stimato e 50 componenti")
    void lotti() {
        List<RichiestaRegistrazione> leggere = IntStream.range(0, 120)
                .mapToObj(i -> RichiestaRegistrazione.dipendenza("pkg:maven/x/l" + i + "@1", "", List.of())).toList();
        assertThat(ServizioRegistrazione.lotti(leggere)).extracting(List::size).containsExactly(50, 50, 20);

        List<String> molte = IntStream.range(0, 40).mapToObj(i -> "pkg:maven/x/d" + i + "@1").toList();
        List<RichiestaRegistrazione> pesanti = IntStream.range(0, 10)
                .mapToObj(i -> RichiestaRegistrazione.dipendenza("pkg:maven/x/p" + i + "@1", "", molte)).toList();
        // 53k + 91k*40 = 3.693.000 → 4 per lotto
        assertThat(ServizioRegistrazione.lotti(pesanti)).extracting(List::size).containsExactly(4, 4, 2);
        assertThat(ServizioRegistrazione.lotti(List.of())).isEmpty();
    }

    @Test
    @DisplayName("Un grafo di 120 componenti si registra in più lotti sequenziali")
    void grafoGrande() {
        Map<String, String> lic = new LinkedHashMap<>();
        Map<String, List<String>> archi = new LinkedHashMap<>();
        String prec = null;
        for (int i = 0; i < 120; i++) {
            String p = "pkg:maven/x/n" + i + "@1";
            lic.put(p, "MIT");
            archi.put(p, prec == null ? List.of() : List.of(prec));
            prec = p;
        }
        var esito = servizio.registraSbom(new DocumentoSbom(Optional.empty(), lic, archi), Optional.empty());
        assertThat(esito.registrati()).isEqualTo(120);
        assertThat(registro.lottiRicevuti()).hasSize(3);
    }
}
