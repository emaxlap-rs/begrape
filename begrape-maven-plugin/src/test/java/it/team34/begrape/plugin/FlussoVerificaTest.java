package it.team34.begrape.plugin;

import it.team34.begrape.dominio.DocumentoSbom;
import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.dominio.RichiestaRegistrazione;
import it.team34.begrape.dominio.Ruolo;
import it.team34.begrape.porte.ArchivioSbom;
import it.team34.begrape.porte.ClientRegistro;
import it.team34.begrape.porte.Scanner;
import it.team34.begrape.sbom.ScrittoreSbom;
import it.team34.begrape.testkit.ArchivioInMemoria;
import it.team34.begrape.testkit.ClientRegistroInMemoria;
import it.team34.begrape.testkit.ScannerFinto;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class FlussoVerificaTest {

    static final String APP = "pkg:maven/it.team34/app-a@1.0.0?type=jar";
    static final String B = "pkg:maven/it.team34/livello-b@1.0.0?type=jar";
    static final String LOG = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar";
    // chiavi fittizie generate per il test: non corrispondono a nessun account reale
    static final String CHIAVE_REG = "0x" + "1a".repeat(32);
    static final String CHIAVE_SEG = "0x" + "2b".repeat(32);
    static final String REG = "0xregistrante";
    static final String SEG = "0xsegnalatore";

    final ClientRegistroInMemoria registro = new ClientRegistroInMemoria()
            .conRuolo(Ruolo.REGISTRANTE, REG).conRuolo(Ruolo.SEGNALATORE, SEG);
    final ArchivioInMemoria archivio = new ArchivioInMemoria();
    ScannerFinto scanner = new ScannerFinto();
    final List<String> info = new ArrayList<>();
    final List<String> avvisi = new ArrayList<>();

    final Fabbrica fabbrica = new Fabbrica() {
        @Override
        public ClientRegistro registro(Optional<String> chiave) {
            return registro.vista(chiave.map(k -> k.equals(CHIAVE_REG) ? REG : SEG).orElse(null));
        }

        @Override
        public ArchivioSbom archivio() {
            return archivio;
        }

        @Override
        public Scanner scanner() {
            return scanner;
        }
    };

    static DocumentoSbom sbom(String progetto) {
        Map<String, String> lic = new LinkedHashMap<>();
        lic.put(progetto, "Apache-2.0");
        lic.put(B, "MIT");
        lic.put(LOG, "Apache-2.0");
        return new DocumentoSbom(Optional.of(progetto), lic, Map.of(progetto, List.of(B), B, List.of(LOG)));
    }

    Configurazione config(Gravita soglia, boolean falli, Optional<String> reg, Optional<String> seg) {
        return new Configurazione(soglia, "http://nodo", "0x5FbDB2315678afecb367f032d93F642f64180aa3", falli, "grype",
                "http://ipfs", Duration.ofSeconds(30), reg, seg);
    }

    FlussoVerifica.Esito esegui(Configurazione c, DocumentoSbom s) {
        return new FlussoVerifica(c, fabbrica, new Uscita() {
            @Override
            public void info(String m) {
                info.add(m);
            }

            @Override
            public void avviso(String m) {
                avvisi.add(m);
            }
        }).esegui(s, ScrittoreSbom.scrivi(s));
    }

    String log() {
        return String.join("\n", info) + "\n" + String.join("\n", avvisi);
    }

    @Test
    @Tag("rf-03_02")
    @Tag("rf-02_02")
    @Tag("rf-02_05")
    @Tag("rf-02_06")
    @Tag("rnf-11")
    @DisplayName("rf-02_02 rf-02_05 rf-02_06 rf-03_02 rnf-11 lo scanner trova una critical: la build fallisce, report completo")
    void scannerOltreSoglia() {
        scanner.con(LOG, "CVE-2021-44228", Gravita.CRITICAL).con(B, "CVE-1", Gravita.LOW);
        var e = esegui(config(Gravita.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP));
        assertThat(e.fallita()).isTrue();
        assertThat(e.riepilogo()).contains("CVE-2021-44228").contains("Azione:");
        assertThat(scanner.ultimaSbom().purl()).as("tutti i componenti, registrati e non").containsExactlyInAnyOrder(APP, B, LOG);
        assertThat(log()).contains("Grype 0.115.0-finto").contains("2026-12-01").contains("[critical  ] CVE-2021-44228 " + LOG + " origine=scanner");
        assertThat(e.righe().get(0).id()).as("ordine per gravità decrescente").isEqualTo("CVE-2021-44228");
        assertThat(e.nonRegistrati()).containsExactlyInAnyOrder(APP, B, LOG);
    }

    @Test
    @Tag("rf-03_01")
    @Tag("rf-03_04")
    @DisplayName("rf-03_01 rf-03_04 sotto la soglia la build prosegue; con soglia low la stessa SBOM fallisce")
    void soglie() {
        scanner.con(B, "CVE-1", Gravita.MEDIUM).con(B, "CVE-2", Gravita.NEGLIGIBLE);
        assertThat(esegui(config(Gravita.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP)).fallita()).isFalse();
        assertThat(esegui(config(Gravita.MEDIUM, true, Optional.empty(), Optional.empty()), sbom(APP)).fallita()).isTrue();
        assertThat(esegui(config(Gravita.CRITICAL, true, Optional.empty(), Optional.empty()), sbom(APP)).fallita()).isFalse();
        scanner = new ScannerFinto().con(B, "CVE-2", Gravita.NEGLIGIBLE).con(B, "CVE-3", Gravita.UNKNOWN);
        assertThat(esegui(config(Gravita.LOW, true, Optional.empty(), Optional.empty()), sbom(APP)).fallita())
                .as("negligible e unknown non superano mai la soglia").isFalse();
    }

    @Test
    @Tag("rf-03_03")
    @Tag("rf-02_01")
    @Tag("rf-10_01")
    @DisplayName("rf-02_01 rf-03_03 rf-10_01 componente colpito nel registro: la build fallisce con origine e percorso")
    void registroColpito() {
        registro.comeAccount(REG);
        registro.registra(RichiestaRegistrazione.dipendenza(LOG, "", List.of()));
        registro.registra(RichiestaRegistrazione.dipendenza(B, "", List.of(LOG)));
        registro.comeAccount(SEG).segnala(LOG, "CVE-2021-44228", Gravita.CRITICAL);
        scanner.assente();
        var e = esegui(config(Gravita.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP));
        assertThat(e.fallita()).isTrue();
        assertThat(log()).contains(B + " origine=registro da " + LOG + " percorso: " + B + " → " + LOG);
        assertThat(e.nonRegistrati()).containsExactly(APP);
    }

    @Test
    @Tag("rf-08_10")
    @Tag("rf-03_03")
    @DisplayName("rf-08_10 rf-03_03 una segnalazione ritirata compare nel report ma non fa fallire")
    void ritirataNonConta() {
        registro.comeAccount(REG).registra(RichiestaRegistrazione.dipendenza(LOG, "", List.of()));
        registro.comeAccount(SEG).segnala(LOG, "CVE-2021-44228", Gravita.CRITICAL);
        registro.ritira(LOG, "CVE-2021-44228");
        var e = esegui(config(Gravita.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP));
        assertThat(e.fallita()).isFalse();
        assertThat(log()).contains("ritirata");
    }

    @Test
    @Tag("rf-04_04")
    @Tag("rnf-06")
    @DisplayName("rf-04_04 rnf-06 registro irraggiungibile con fail attivo: la build si interrompe")
    void registroIrraggiungibileFallisce() {
        registro.irraggiungibile();
        assertThatThrownBy(() -> esegui(config(Gravita.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP)))
                .isInstanceOf(FlussoVerifica.Interruzione.class).hasMessageContaining("non risponde")
                .hasMessageContaining("falliSeRegistroIrraggiungibile");
    }

    @Test
    @Tag("rf-04_04")
    @DisplayName("rf-04_04 registro irraggiungibile con fail disattivo: avviso e sola scansione")
    void registroIrraggiungibileProsegue() {
        registro.irraggiungibile();
        scanner.con(B, "CVE-1", Gravita.LOW);
        var e = esegui(config(Gravita.HIGH, false, Optional.of(CHIAVE_REG), Optional.of(CHIAVE_SEG)), sbom(APP));
        assertThat(e.fallita()).isFalse();
        assertThat(avvisi).anyMatch(a -> a.contains("sola scansione"));
        assertThat(log()).contains("Registro: non raggiungibile");
        assertThat(e.progettoRegistrato()).isFalse();
    }

    @Test
    @Tag("rf-02_03")
    @DisplayName("rf-02_03 senza Grype: solo registro, elenco dei componenti non analizzati")
    void senzaGrype() {
        scanner.assente();
        var e = esegui(config(Gravita.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP));
        assertThat(e.nonAnalizzati()).containsExactlyInAnyOrder(APP, B, LOG);
        assertThat(log()).contains("Componenti non analizzati dallo scanner (3)").contains("Azione:");
    }

    @Test
    @Tag("rf-04_05")
    @DisplayName("rf-04_05 senza credenziali: letture, scansione e report, nessuna transazione")
    void senzaCredenziali() {
        scanner.con(LOG, "CVE-2021-44228", Gravita.CRITICAL);
        esegui(config(Gravita.HIGH, true, Optional.empty(), Optional.empty()), sbom(APP));
        assertThat(registro.transazioni()).isZero();
        assertThat(registro.numeroComponenti()).isZero();
    }

    @Test
    @Tag("rf-06_12")
    @Tag("rf-06_08")
    @Tag("rf-08_08")
    @DisplayName("rf-06_08 rf-06_12 rf-08_08 build fallita: dipendenze registrate e segnalate, progetto no")
    void fallitaRegistraDipendenze() {
        scanner.con(LOG, "CVE-2021-44228", Gravita.CRITICAL).con(LOG, "CVE-NEG", Gravita.NEGLIGIBLE);
        var e = esegui(config(Gravita.HIGH, true, Optional.of(CHIAVE_REG), Optional.of(CHIAVE_SEG)), sbom(APP));
        assertThat(e.fallita()).isTrue();
        assertThat(registro.componente(B)).isPresent();
        assertThat(registro.componente(LOG)).isPresent();
        assertThat(registro.componente(APP)).isEmpty();
        assertThat(e.progettoRegistrato()).isFalse();
        assertThat(registro.segnalataAttiva(LOG, "CVE-2021-44228")).isTrue();
        assertThat(registro.segnalazioni(LOG)).hasSize(1);
        assertThat(log()).contains("il progetto non viene registrato");
    }

    @Test
    @Tag("rf-06_05")
    @Tag("rf-06_06")
    @DisplayName("rf-06_05 rf-06_06 build riuscita con registrante: progetto registrato con hash e riferimento")
    void riuscitaRegistraProgetto() {
        var e = esegui(config(Gravita.HIGH, true, Optional.of(CHIAVE_REG), Optional.empty()), sbom(APP));
        assertThat(e.fallita()).isFalse();
        assertThat(e.progettoRegistrato()).isTrue();
        var app = registro.componente(APP).orElseThrow();
        assertThat(app.hashSbom()).isPresent();
        assertThat(app.riferimentoSbom()).isPresent();
        assertThat(app.dipendenze()).containsExactly(B);
        assertThat(archivio.numeroFile()).isEqualTo(1);
        // seconda build: il progetto è già presente, nessun errore
        var seconda = esegui(config(Gravita.HIGH, true, Optional.of(CHIAVE_REG), Optional.empty()), sbom(APP));
        assertThat(seconda.progettoRegistrato()).isFalse();
        assertThat(log()).contains("già presente");
    }

    @Test
    @Tag("rf-08_08")
    @DisplayName("rf-08_08 solo segnalatore: segnala solo componenti già registrati, una volta")
    void soloSegnalatore() {
        registro.comeAccount(REG).registra(RichiestaRegistrazione.dipendenza(LOG, "", List.of()));
        scanner.con(LOG, "CVE-2021-44228", Gravita.CRITICAL).con(B, "CVE-B", Gravita.HIGH);
        esegui(config(Gravita.HIGH, true, Optional.empty(), Optional.of(CHIAVE_SEG)), sbom(APP));
        esegui(config(Gravita.HIGH, true, Optional.empty(), Optional.of(CHIAVE_SEG)), sbom(APP));
        assertThat(registro.segnalazioni(LOG)).hasSize(1);
        assertThat(registro.componente(B)).isEmpty();
        assertThat(avvisi).noneMatch(a -> a.contains("Segnalazione"));
    }

    @Test
    @Tag("rf-06_10")
    @DisplayName("rf-06_10 progetto SNAPSHOT: non registrato")
    void snapshot() {
        String snap = "pkg:maven/it.team34/app-a@1.0.0-SNAPSHOT?type=jar";
        var e = esegui(config(Gravita.HIGH, true, Optional.of(CHIAVE_REG), Optional.empty()), sbom(snap));
        assertThat(e.progettoRegistrato()).isFalse();
        assertThat(registro.componente(snap)).isEmpty();
        assertThat(registro.componente(B)).isPresent();
    }

    @Test
    @Tag("rnf-06")
    @DisplayName("rnf-06 archivio irraggiungibile alla registrazione del progetto: interruzione o avviso secondo il parametro")
    void archivioIrraggiungibile() {
        archivio.rendiIrraggiungibile();
        assertThatThrownBy(() -> esegui(config(Gravita.HIGH, true, Optional.of(CHIAVE_REG), Optional.empty()), sbom(APP)))
                .isInstanceOf(FlussoVerifica.Interruzione.class);
        var e = esegui(config(Gravita.HIGH, false, Optional.of(CHIAVE_REG), Optional.empty()), sbom(APP));
        assertThat(e.progettoRegistrato()).isFalse();
        assertThat(avvisi).anyMatch(a -> a.contains("Registrazione del progetto non riuscita"));
    }

    @Test
    @Tag("rf-05_03")
    @DisplayName("Errori di registrazione e segnalazione diventano avvisi e non interrompono il flusso")
    void erroriComeAvvisi() {
        registro.comeAccount(REG).registra(RichiestaRegistrazione.dipendenza(LOG, "", List.of()));
        scanner.con(LOG, "CVE-1", Gravita.HIGH);
        // chiavi valide ma account senza ruolo: il fake rifiuta registrazione e segnalazione
        Fabbrica senzaRuoli = new Fabbrica() {
            public ClientRegistro registro(Optional<String> chiave) {
                return registro.vista(chiave.isPresent() ? "0xnessuno" : null);
            }

            public ArchivioSbom archivio() {
                return archivio;
            }

            public Scanner scanner() {
                return scanner;
            }
        };
        var e = new FlussoVerifica(config(Gravita.CRITICAL, true, Optional.of(CHIAVE_REG), Optional.of(CHIAVE_SEG)), senzaRuoli,
                new Uscita() {
                    public void info(String m) {
                        info.add(m);
                    }

                    public void avviso(String m) {
                        avvisi.add(m);
                    }
                }).esegui(sbom(APP), new byte[]{1});
        assertThat(e.fallita()).isFalse();
        assertThat(avvisi).anyMatch(a -> a.contains("Registrazione delle dipendenze non riuscita") && a.contains("Azione:"))
                .anyMatch(a -> a.contains("Segnalazione di CVE-1"))
                .anyMatch(a -> a.contains("Registrazione del progetto non riuscita"));
    }

    @Test
    @Tag("rnf-10")
    @DisplayName("rnf-10 le chiavi non compaiono mai nel log")
    void chiaviMaiNelLog() {
        scanner.con(LOG, "CVE-2021-44228", Gravita.CRITICAL);
        var c = config(Gravita.HIGH, true, Optional.of(CHIAVE_REG), Optional.of(CHIAVE_SEG));
        esegui(c, sbom(APP));
        String tutto = log() + c;
        assertThat(tutto).doesNotContain(CHIAVE_REG.substring(2)).doesNotContain(CHIAVE_SEG.substring(2));
    }
}
