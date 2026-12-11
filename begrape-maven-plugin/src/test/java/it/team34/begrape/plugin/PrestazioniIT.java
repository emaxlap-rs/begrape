package it.team34.begrape.plugin;

import it.team34.begrape.archivio.ArchivioFileSystem;
import it.team34.begrape.dominio.DocumentoSbom;
import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.dominio.Ruolo;
import it.team34.begrape.registro.ClientRegistroWeb3j;
import it.team34.begrape.sbom.ScrittoreSbom;
import it.team34.begrape.scanner.ScannerGrype;
import it.team34.begrape.servizi.ServizioRegistrazione;
import it.team34.begrape.testkit.NodoAnvil;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Random;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * rnf-01: tempo aggiunto da BeGrape a mvn verify con 100 componenti già registrati, Anvil locale e Grype reale.
 * Si misura FlussoVerifica (registro + Grype + report + decisione), cioè tutto il lavoro del goal oltre alla
 * risoluzione delle dipendenze che Maven fa comunque.
 */
class PrestazioniIT {

    @TempDir
    Path dir;

    @Test
    @Tag("rnf-01")
    @DisplayName("rnf-01 verifica di 100 componenti già registrati in ≤ 30 s")
    void centoComponenti() throws Exception {
        var grype = new ScannerGrype(Path.of(System.getenv().getOrDefault("BEGRAPE_PERCORSO_GRYPE", "grype")), Duration.ofSeconds(180));
        Assumptions.assumeTrue(grype.disponibile(), "Grype non installato");
        Duration t = Duration.ofSeconds(30);
        try (NodoAnvil nodo = NodoAnvil.avvia()) {
            var admin = NodoAnvil.account(0);
            String indirizzo = ClientRegistroWeb3j.distribuisci(nodo.url(), admin, t);
            // DAG casuale con seme fisso: in media 3 dipendenze verso componenti precedenti, più il progetto in cima
            Random caso = new Random(42);
            Map<String, String> lic = new LinkedHashMap<>();
            Map<String, List<String>> archi = new LinkedHashMap<>();
            List<String> nodi = new ArrayList<>();
            String progetto = "pkg:maven/it.team34.prestazioni/app@1.0.0?type=jar";
            lic.put(progetto, "Apache-2.0");
            for (int i = 0; i < 100; i++) {
                String p = "pkg:maven/it.team34.prestazioni/c" + i + "@1.0.0?type=jar";
                List<String> dip = new ArrayList<>();
                for (int k = 0; k < 3 && !nodi.isEmpty(); k++) {
                    String d = nodi.get(caso.nextInt(nodi.size()));
                    if (!dip.contains(d)) {
                        dip.add(d);
                    }
                }
                lic.put(p, "MIT");
                archi.put(p, dip);
                nodi.add(p);
            }
            archi.put(progetto, nodi.subList(80, 100));
            DocumentoSbom sbom = new DocumentoSbom(Optional.of(progetto), lic, archi);
            String chiave = org.web3j.utils.Numeric.toHexStringWithPrefixZeroPadded(admin.getEcKeyPair().getPrivateKey(), 64);
            try (var c = new ClientRegistroWeb3j(nodo.url(), indirizzo, Optional.of(admin), t)) {
                c.concediRuolo(Ruolo.REGISTRANTE, admin.getAddress());
                c.concediRuolo(Ruolo.SEGNALATORE, admin.getAddress());
                new ServizioRegistrazione(c, new ArchivioFileSystem(dir), s -> { }).registraSbom(sbom, Optional.of(new byte[]{1}));
                c.segnala(nodi.get(0), "CVE-2026-0001", Gravita.MEDIUM);
            }

            var config = new Configurazione(Gravita.HIGH, nodo.url(), indirizzo, true, System.getenv().getOrDefault("BEGRAPE_PERCORSO_GRYPE", "grype"), dir.toUri().toString(), t,
                    Optional.empty(), Optional.empty());
            List<String> righe = new ArrayList<>();
            Uscita uscita = new Uscita() {
                public void info(String m) {
                    righe.add(m);
                }

                public void avviso(String m) {
                    righe.add(m);
                }
            };
            long inizio = System.nanoTime();
            var esito = new FlussoVerifica(config, Fabbrica.reale(config), uscita).esegui(sbom, ScrittoreSbom.scrivi(sbom));
            Duration durata = Duration.ofNanos(System.nanoTime() - inizio);

            assertThat(esito.nonRegistrati()).isEmpty();
            assertThat(esito.righe()).anyMatch(r -> r.id().equals("CVE-2026-0001"));
            String risultato = "rnf-01: verifica di 101 componenti registrati (100 + progetto) in " + durata.toMillis() + " ms";
            System.out.println(risultato);
            Path rapporto = Path.of("target", "prestazioni-rnf-01.txt");
            Files.createDirectories(rapporto.getParent());
            Files.writeString(rapporto, risultato + System.lineSeparator());
            assertThat(durata).isLessThanOrEqualTo(Duration.ofSeconds(30));
        }
    }
}
