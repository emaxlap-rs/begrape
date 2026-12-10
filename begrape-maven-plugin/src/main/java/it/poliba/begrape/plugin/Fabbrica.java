package it.poliba.begrape.plugin;

import it.poliba.begrape.BeGrape;
import it.poliba.begrape.porte.ArchivioSbom;
import it.poliba.begrape.porte.ClientRegistro;
import it.poliba.begrape.porte.Scanner;
import it.poliba.begrape.registro.ClientRegistroWeb3j;
import it.poliba.begrape.scanner.ScannerGrype;
import org.web3j.crypto.Credentials;

import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;

/** Costruisce gli adattatori: quella reale usa web3j, IPFS e Grype; nei test si passano i fake (rnf-17). */
public interface Fabbrica {

    /** Client del registro con la chiave indicata; vuota → sola lettura. */
    ClientRegistro registro(Optional<String> chiave);

    ArchivioSbom archivio();

    Scanner scanner();

    static Fabbrica reale(Configurazione c) {
        return new Fabbrica() {
            @Override
            public ClientRegistro registro(Optional<String> chiave) {
                return new ClientRegistroWeb3j(c.urlNodo(), c.indirizzoRegistro(), chiave.map(Credentials::create), c.timeout());
            }

            @Override
            public ArchivioSbom archivio() {
                return BeGrape.archivioDa(c.urlIpfs(), c.timeout());
            }

            @Override
            public Scanner scanner() {
                return new ScannerGrype(Path.of(c.percorsoGrype()), Duration.ofSeconds(Math.max(120, c.timeout().toSeconds())));
            }
        };
    }
}
