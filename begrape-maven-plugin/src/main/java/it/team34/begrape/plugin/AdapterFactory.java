package it.team34.begrape.plugin;

import it.team34.begrape.BeGrape;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.SbomArchive;
import it.team34.begrape.interfaces.Scanner;
import it.team34.begrape.registry.Web3jRegistryClient;
import it.team34.begrape.scanner.GrypeScanner;
import org.web3j.crypto.Credentials;

import java.nio.file.Path;
import java.time.Duration;
import java.util.Optional;

/** Costruisce gli adattatori: quella reale usa web3j, IPFS e Grype; nei test si passano i fake (rnf-17). */
public interface AdapterFactory {

    /** Client del registro con la chiave indicata; vuota → sola lettura. */
    RegistryClient registry(Optional<String> key);

    SbomArchive archive();

    Scanner scanner();

    static AdapterFactory real(PluginConfiguration c) {
        return new AdapterFactory() {
            @Override
            public RegistryClient registry(Optional<String> key) {
                return new Web3jRegistryClient(c.nodeUrl(), c.registryAddress(), key.map(Credentials::create), c.timeout());
            }

            @Override
            public SbomArchive archive() {
                return BeGrape.archiveFrom(c.ipfsUrl(), c.timeout());
            }

            @Override
            public Scanner scanner() {
                return new GrypeScanner(Path.of(c.grypePath()), Duration.ofSeconds(Math.max(120, c.timeout().toSeconds())));
            }
        };
    }
}
