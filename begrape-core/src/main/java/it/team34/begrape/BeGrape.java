package it.team34.begrape;

import it.team34.begrape.archive.FileSystemArchive;
import it.team34.begrape.archive.IpfsArchive;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.interfaces.AlertListener;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.SbomArchive;
import it.team34.begrape.interfaces.Scanner;
import it.team34.begrape.interfaces.Subscription;
import it.team34.begrape.registry.Web3jRegistryClient;
import it.team34.begrape.scanner.GrypeScanner;
import it.team34.begrape.service.IntegrityService;
import it.team34.begrape.service.QueryService;
import it.team34.begrape.service.RegistrationService;
import it.team34.begrape.service.ReportingService;
import it.team34.begrape.service.RescanService;
import it.team34.begrape.service.RoleService;
import it.team34.begrape.types.Component;
import it.team34.begrape.types.IntegrityResult;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.SecurityStatus;
import it.team34.begrape.types.Severity;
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
 * BeGrape bg = BeGrape.builder().nodeUrl("http://127.0.0.1:8545").registryAddress("0x5FbD…0aa3")
 *     .credentials(Optional.of(key)).archive(new IpfsArchive(…)).scanner(new GrypeScanner(…)).build();
 * </pre>
 */
public final class BeGrape implements AutoCloseable {

    // valori predefiniti (§7.2) usati dal builder quando non se ne indicano altri

    /** URL predefinito del nodo: Anvil locale. */
    public static final String NODE_URL = "http://127.0.0.1:8545";
    /** Indirizzo predefinito del registro: primo deploy su un Anvil appena avviato. */
    public static final String REGISTRY_ADDRESS = "0x5FbDB2315678afecb367f032d93F642f64180aa3";
    /** URL predefinito dell'archivio: API locale di Kubo. */
    public static final String IPFS_URL = "http://127.0.0.1:5001";

    private final RegistryClient registry;
    private final RegistrationService registration;
    private final QueryService query;
    private final ReportingService reporting;
    private final IntegrityService integrity;
    private final RescanService rescan;
    private final RoleService roles;

    private BeGrape(RegistryClient registry, SbomArchive archive, Scanner scanner, Consumer<String> warnings) {
        this.registry = registry;
        this.registration = new RegistrationService(registry, archive, warnings);
        this.query = new QueryService(registry);
        this.reporting = new ReportingService(registry);
        this.integrity = new IntegrityService(registry, archive);
        this.rescan = new RescanService(registry, scanner, warnings);
        this.roles = new RoleService(registry);
    }

    public static Builder builder() {
        return new Builder();
    }

    /** Archivio dall'URL: {@code file:…} → cartella locale, altrimenti API di Kubo. */
    public static SbomArchive archiveFrom(String url, Duration timeout) {
        return url.startsWith("file:") ? new FileSystemArchive(Path.of(URI.create(url)))
                : new IpfsArchive(URI.create(url), timeout);
    }

    public boolean isRegistryAvailable() {
        return registry.isAvailable();
    }

    // registrazione
    public RegistrationService.Outcome registerSbom(SbomDocument sbom, Optional<byte[]> projectSbomFile) {
        return registration.registerSbom(sbom, projectSbomFile);
    }

    public String register(RegistrationRequest request) {
        return registration.register(request);
    }

    // interrogazione
    public Optional<Component> component(String purl) {
        return query.component(purl);
    }

    public List<String> directDependencies(String purl) {
        return query.directDependencies(purl);
    }

    public List<String> transitiveDependencies(String purl) {
        return query.transitiveDependencies(purl);
    }

    public List<String> directDependents(String purl) {
        return query.directDependents(purl);
    }

    public List<String> transitiveDependents(String purl) {
        return query.transitiveDependents(purl);
    }

    public SecurityStatus securityStatus(String purl) {
        return query.securityStatus(purl);
    }

    public Map<String, SecurityStatus> securityStatus(Collection<String> purls) {
        return query.securityStatus(purls);
    }

    // segnalazione e alert
    public void report(String purl, String vulnerabilityId, Severity severity) {
        reporting.report(purl, vulnerabilityId, severity);
    }

    public void withdraw(String purl, String vulnerabilityId) {
        reporting.withdraw(purl, vulnerabilityId);
    }

    public boolean isActivelyReported(String purl, String vulnerabilityId) {
        return reporting.isActivelyReported(purl, vulnerabilityId);
    }

    public Subscription subscribe(Set<String> purls, AlertListener listener) {
        return reporting.subscribe(purls, listener);
    }

    // verifica, riscansione, ruoli
    public IntegrityResult verifyIntegrity(String purl) {
        return integrity.verify(purl);
    }

    public RescanService.Summary rescan() {
        return rescan.run();
    }

    public void grantRole(Role role, String address) {
        roles.grant(role, address);
    }

    public void revokeRole(Role role, String address) {
        roles.revoke(role, address);
    }

    /** Libera le risorse di rete; chiude anche un client passato con {@link Builder#registry(RegistryClient)}, se è chiudibile. */
    @Override
    public void close() {
        if (registry instanceof AutoCloseable c) {
            try {
                c.close();
            } catch (Exception ignored) {
                // chiusura best effort delle risorse di rete
            }
        }
    }

    public static final class Builder {
        private String nodeUrl = NODE_URL;
        private String registryAddress = REGISTRY_ADDRESS;
        private Optional<String> privateKey = Optional.empty();
        private Duration timeout = Duration.ofSeconds(30);
        private RegistryClient registry;
        private SbomArchive archive;
        private Scanner scanner;
        private Consumer<String> warnings = s -> { };

        public Builder nodeUrl(String url) {
            this.nodeUrl = url;
            return this;
        }

        /** Indirizzo del registro: {@code 0x} seguito da 40 cifre esadecimali. */
        public Builder registryAddress(String address) {
            this.registryAddress = address;
            return this;
        }

        /** Chiave privata di 64 cifre esadecimali, con o senza {@code 0x}; vuoto → solo letture (rf-04_05). */
        public Builder credentials(Optional<String> privateKey) {
            this.privateKey = privateKey;
            return this;
        }

        public Builder timeout(Duration timeout) {
            this.timeout = timeout;
            return this;
        }

        /**
         * Client del registro alternativo (per esempio un fake nei test). Sostituisce quello costruito dal builder:
         * {@code nodeUrl}, {@code registryAddress} e {@code credentials} vengono ignorati e non controllati;
         * {@code timeout} non si applica al registro, ma resta valido per l'archivio predefinito.
         */
        public Builder registry(RegistryClient registry) {
            this.registry = registry;
            return this;
        }

        public Builder archive(SbomArchive archive) {
            this.archive = archive;
            return this;
        }

        public Builder scanner(Scanner scanner) {
            this.scanner = scanner;
            return this;
        }

        public Builder warnings(Consumer<String> warnings) {
            this.warnings = warnings;
            return this;
        }

        public BeGrape build() {
            RegistryClient r = registry != null ? registry
                    : new Web3jRegistryClient(nodeUrl, checkedAddress(registryAddress), privateKey.map(Builder::toCredentials), timeout);
            SbomArchive a = archive != null ? archive : archiveFrom(IPFS_URL, timeout);
            Scanner s = scanner != null ? scanner : new GrypeScanner(Path.of("grype"), Duration.ofSeconds(120));
            return new BeGrape(r, a, s, warnings);
        }

        /** Stesso formato richiesto dal demone; il valore non compare nell'errore: potrebbe essere una chiave scambiata di posto. */
        private static String checkedAddress(String address) {
            if (address == null || !address.matches("0x[0-9a-fA-F]{40}")) {
                throw new BeGrapeException("L'indirizzo del registro indicato non è valido",
                        "indicare un indirizzo formato da 0x seguito da 40 cifre esadecimali");
            }
            return address;
        }

        /** Controlla la chiave prima di usarla; l'errore non ne riporta il valore, che finirebbe nei log. */
        private static Credentials toCredentials(String privateKey) {
            if (!privateKey.matches("(0x)?[0-9a-fA-F]{64}")) {
                throw new BeGrapeException("La chiave privata indicata non è valida",
                        "fornire una chiave di 64 cifre esadecimali, con o senza il prefisso 0x");
            }
            return Credentials.create(privateKey);
        }
    }
}
