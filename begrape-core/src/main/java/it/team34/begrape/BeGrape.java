package it.team34.begrape;

import it.team34.begrape.archivio.ArchivioFileSystem;
import it.team34.begrape.archivio.ArchivioIpfs;
import it.team34.begrape.dominio.Componente;
import it.team34.begrape.dominio.DocumentoSbom;
import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.dominio.RichiestaRegistrazione;
import it.team34.begrape.dominio.RisultatoVerifica;
import it.team34.begrape.dominio.Ruolo;
import it.team34.begrape.dominio.StatoSicurezza;
import it.team34.begrape.porte.ArchivioSbom;
import it.team34.begrape.porte.AscoltatoreAlert;
import it.team34.begrape.porte.ClientRegistro;
import it.team34.begrape.porte.Scanner;
import it.team34.begrape.porte.Sottoscrizione;
import it.team34.begrape.registro.ClientRegistroWeb3j;
import it.team34.begrape.scanner.ScannerGrype;
import it.team34.begrape.servizi.ServizioInterrogazione;
import it.team34.begrape.servizi.ServizioRegistrazione;
import it.team34.begrape.servizi.ServizioRiscansione;
import it.team34.begrape.servizi.ServizioRuoli;
import it.team34.begrape.servizi.ServizioSegnalazione;
import it.team34.begrape.servizi.ServizioVerificaIntegrita;
import org.web3j.crypto.Credentials;

import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;

/**
 * Facciata pubblica della libreria (rf-05_01): nessuna dipendenza da Maven (rf-05_02).
 * <pre>
 * BeGrape bg = BeGrape.builder().urlNodo("http://127.0.0.1:8545").indirizzoRegistro("0x5FbD…0aa3")
 *     .credenziali(Optional.of(chiave)).archivio(new ArchivioIpfs(…)).scanner(new ScannerGrype(…)).build();
 * </pre>
 */
public final class BeGrape implements AutoCloseable {

    /** Valori predefiniti (§7.2). */
    public static final String URL_NODO = "http://127.0.0.1:8545";
    public static final String INDIRIZZO_REGISTRO = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
    public static final String URL_IPFS = "http://127.0.0.1:5001";

    private final ClientRegistro registro;
    private final ServizioRegistrazione registrazione;
    private final ServizioInterrogazione interrogazione;
    private final ServizioSegnalazione segnalazione;
    private final ServizioVerificaIntegrita verifica;
    private final ServizioRiscansione riscansione;
    private final ServizioRuoli ruoli;

    private BeGrape(ClientRegistro registro, ArchivioSbom archivio, Scanner scanner, Consumer<String> avvisi) {
        this.registro = registro;
        this.registrazione = new ServizioRegistrazione(registro, archivio, avvisi);
        this.interrogazione = new ServizioInterrogazione(registro);
        this.segnalazione = new ServizioSegnalazione(registro);
        this.verifica = new ServizioVerificaIntegrita(registro, archivio);
        this.riscansione = new ServizioRiscansione(registro, scanner, avvisi);
        this.ruoli = new ServizioRuoli(registro);
    }

    public static Builder builder() {
        return new Builder();
    }

    /** Archivio dall'URL: {@code file:…} → cartella locale, altrimenti API di Kubo. */
    public static ArchivioSbom archivioDa(String url, Duration timeout) {
        return url.startsWith("file:") ? new ArchivioFileSystem(Path.of(URI.create(url)))
                : new ArchivioIpfs(URI.create(url), timeout);
    }

    public boolean registroDisponibile() {
        return registro.disponibile();
    }

    // registrazione
    public ServizioRegistrazione.Esito registraSbom(DocumentoSbom sbom, Optional<byte[]> fileSbomProgetto) {
        return registrazione.registraSbom(sbom, fileSbomProgetto);
    }

    public String registra(RichiestaRegistrazione richiesta) {
        return registrazione.registra(richiesta);
    }

    // interrogazione
    public Optional<Componente> componente(String purl) {
        return interrogazione.componente(purl);
    }

    public List<String> dipendenzeDirette(String purl) {
        return interrogazione.dipendenzeDirette(purl);
    }

    public List<String> dipendenzeTransitive(String purl) {
        return interrogazione.dipendenzeTransitive(purl);
    }

    public List<String> dipendentiDiretti(String purl) {
        return interrogazione.dipendentiDiretti(purl);
    }

    public List<String> dipendentiTransitivi(String purl) {
        return interrogazione.dipendentiTransitivi(purl);
    }

    public StatoSicurezza statoSicurezza(String purl) {
        return interrogazione.statoSicurezza(purl);
    }

    public Map<String, StatoSicurezza> statoSicurezza(Collection<String> purl) {
        return interrogazione.statoSicurezza(purl);
    }

    // segnalazione e alert
    public void segnala(String purl, String idVulnerabilita, Gravita gravita) {
        segnalazione.segnala(purl, idVulnerabilita, gravita);
    }

    public void ritira(String purl, String idVulnerabilita) {
        segnalazione.ritira(purl, idVulnerabilita);
    }

    public boolean segnalataAttiva(String purl, String idVulnerabilita) {
        return segnalazione.segnalataAttiva(purl, idVulnerabilita);
    }

    public Sottoscrizione sottoscrivi(Set<String> purl, AscoltatoreAlert ascoltatore) {
        return segnalazione.sottoscrivi(purl, ascoltatore);
    }

    // verifica, riscansione, ruoli
    public RisultatoVerifica verificaIntegrita(String purl) {
        return verifica.verifica(purl);
    }

    public ServizioRiscansione.Riepilogo riscansiona() {
        return riscansione.esegui();
    }

    public void concediRuolo(Ruolo ruolo, String indirizzo) {
        ruoli.concedi(ruolo, indirizzo);
    }

    public void revocaRuolo(Ruolo ruolo, String indirizzo) {
        ruoli.revoca(ruolo, indirizzo);
    }

    @Override
    public void close() {
        if (registro instanceof AutoCloseable c) {
            try {
                c.close();
            } catch (Exception ignorata) {
                // chiusura best effort delle risorse di rete
            }
        }
    }

    public static final class Builder {
        private String urlNodo = URL_NODO;
        private String indirizzoRegistro = INDIRIZZO_REGISTRO;
        private Optional<String> chiave = Optional.empty();
        private Duration timeout = Duration.ofSeconds(30);
        private ClientRegistro registro;
        private ArchivioSbom archivio;
        private Scanner scanner;
        private Consumer<String> avvisi = s -> { };

        public Builder urlNodo(String url) {
            this.urlNodo = url;
            return this;
        }

        public Builder indirizzoRegistro(String indirizzo) {
            this.indirizzoRegistro = indirizzo;
            return this;
        }

        /** Chiave privata esadecimale; vuoto → solo letture (rf-04_05). */
        public Builder credenziali(Optional<String> chiavePrivata) {
            this.chiave = chiavePrivata;
            return this;
        }

        public Builder timeout(Duration timeout) {
            this.timeout = timeout;
            return this;
        }

        /** Client del registro alternativo (per esempio un fake nei test): sostituisce urlNodo e credenziali. */
        public Builder registro(ClientRegistro registro) {
            this.registro = registro;
            return this;
        }

        public Builder archivio(ArchivioSbom archivio) {
            this.archivio = archivio;
            return this;
        }

        public Builder scanner(Scanner scanner) {
            this.scanner = scanner;
            return this;
        }

        public Builder avvisi(Consumer<String> avvisi) {
            this.avvisi = avvisi;
            return this;
        }

        public BeGrape build() {
            ClientRegistro r = registro != null ? registro
                    : new ClientRegistroWeb3j(urlNodo, indirizzoRegistro, chiave.map(Credentials::create), timeout);
            ArchivioSbom a = archivio != null ? archivio : archivioDa(URL_IPFS, timeout);
            Scanner s = scanner != null ? scanner : new ScannerGrype(Path.of("grype"), Duration.ofSeconds(120));
            return new BeGrape(r, a, s, avvisi);
        }
    }
}
