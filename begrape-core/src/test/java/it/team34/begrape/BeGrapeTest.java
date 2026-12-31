package it.team34.begrape;

import it.team34.begrape.archive.FileSystemArchive;
import it.team34.begrape.archive.IpfsArchive;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.MissingCredentialsException;
import it.team34.begrape.registry.Web3jRegistryClient;
import it.team34.begrape.testkit.AnvilNode;
import it.team34.begrape.testkit.FakeScanner;
import it.team34.begrape.testkit.InMemoryArchive;
import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.Alert;
import it.team34.begrape.types.IntegrityOutcome;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.SecurityStatus.Status;
import it.team34.begrape.types.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.web3j.utils.Numeric;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class BeGrapeTest {

    static final String D = "pkg:maven/x/d@1.0.0";
    static final String B = "pkg:maven/x/b@1.0.0";
    static final String A = "pkg:maven/x/a@1.0.0";

    @TempDir
    Path dir;

    @Test
    @Tag("rf-05_01")
    @Tag("rnf-17")
    @Tag("rnf-18")
    @DisplayName("rf-05_01 rnf-17 rnf-18 la facciata espone tutti i servizi su porte sostituibili")
    void facadeWithFakes() {
        var registry = new InMemoryRegistryClient().withRole(Role.REGISTRANT, "0xr").withRole(Role.REPORTER, "0xs");
        var archive = new InMemoryArchive();
        var scanner = new FakeScanner().with(D, "CVE-1", Severity.HIGH);
        List<String> warnings = new ArrayList<>();
        try (BeGrape bg = BeGrape.builder().registry(registry).archive(archive).scanner(scanner).warnings(warnings::add).build()) {
            assertThat(bg.isRegistryAvailable()).isTrue();
            registry.asAccount("0xr");
            bg.register(RegistrationRequest.dependency(D, "MIT", List.of()));
            // catena A → B → D: i collegamenti transitivi sono diversi da quelli diretti
            var sbom = new SbomDocument(Optional.of(A), Map.of(A, "MIT", B, "MIT", D, "MIT"),
                    Map.of(A, List.of(B), B, List.of(D)));
            bg.registerSbom(sbom, Optional.of("{}".getBytes()));
            assertThat(bg.component(A)).isPresent();
            assertThat(bg.directDependencies(A)).containsExactly(B);
            assertThat(bg.transitiveDependencies(A)).containsExactly(B, D);
            assertThat(bg.directDependents(D)).containsExactly(B);
            assertThat(bg.transitiveDependents(D)).containsExactly(B, A);
            assertThat(bg.verifyIntegrity(A).outcome()).isEqualTo(IntegrityOutcome.COMPLIANT);

            registry.asAccount("0xs");
            List<Alert> received = new ArrayList<>();
            try (var s = bg.subscribe(Set.of(A), received::add)) {
                assertThat(bg.rescan().newReports()).isEqualTo(1);
            }
            assertThat(received).singleElement().extracting(Alert::origin).isEqualTo(D);
            assertThat(bg.isActivelyReported(D, "cve-1")).isTrue();
            assertThat(bg.securityStatus(A).status()).isEqualTo(Status.AFFECTED);
            assertThat(bg.securityStatus(List.of(A, D))).hasSize(2);
            bg.withdraw(D, "CVE-1");
            bg.report(D, "CVE-1", Severity.LOW);
            assertThat(bg.securityStatus(D).effectiveSeverity()).contains(Severity.LOW);

            registry.asAccount(InMemoryRegistryClient.ADMIN);
            bg.grantRole(Role.REPORTER, "0xaltro");
            bg.revokeRole(Role.REPORTER, "0xaltro");
            assertThat(registry.hasRole(Role.REPORTER, "0xaltro")).isFalse();
        }
    }

    @Test
    @DisplayName("L'archivio si sceglie dall'URL: file: o API IPFS")
    void archiveFromUrl() {
        assertThat(BeGrape.archiveFrom(dir.toUri().toString(), Duration.ofSeconds(1))).isInstanceOf(FileSystemArchive.class);
        assertThat(BeGrape.archiveFrom("http://127.0.0.1:5001", Duration.ofSeconds(1))).isInstanceOf(IpfsArchive.class);
    }

    @Test
    @DisplayName("L'URL IPFS predefinito è l'API locale di Kubo")
    void defaultIpfsUrl() {
        assertThat(BeGrape.IPFS_URL).isEqualTo("http://127.0.0.1:5001");
    }

    @Test
    @DisplayName("Gli avvisi di registrazione e riscansione arrivano al destinatario indicato nel builder")
    void warningsAreForwarded() {
        var registry = new InMemoryRegistryClient().withRole(Role.REGISTRANT, "0xr").asAccount("0xr");
        var scanner = new FakeScanner().with(D, "CVE-1", Severity.HIGH);
        List<String> warnings = new ArrayList<>();
        try (BeGrape bg = BeGrape.builder().registry(registry).archive(new InMemoryArchive()).scanner(scanner)
                .warnings(warnings::add).build()) {
            String snapshot = "pkg:maven/x/s@1.0.0-SNAPSHOT";
            bg.registerSbom(new SbomDocument(Optional.empty(), Map.of(D, "MIT", snapshot, "MIT"), Map.of()), Optional.empty());
            assertThat(warnings).singleElement().asString().contains(snapshot, "Azione:");

            warnings.clear();
            // l'account è solo registrante: la segnalazione viene rifiutata e diventa un avviso
            assertThat(bg.rescan().errors()).isEqualTo(1);
            assertThat(warnings).singleElement().asString().contains("CVE-1", D, "non riuscita");
        }
    }

    @Test
    @DisplayName("Il timeout del builder limita l'attesa di un nodo che non risponde")
    void timeoutIsApplied() throws Exception {
        // il socket accetta le connessioni ma non risponde mai
        try (var silentNode = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
             BeGrape bg = BeGrape.builder().nodeUrl("http://127.0.0.1:" + silentNode.getLocalPort())
                     .timeout(Duration.ofMillis(200)).build()) {
            // molto meno dei 30 s predefiniti, con margine per le macchine lente
            assertThat(assertTimeoutPreemptively(Duration.ofSeconds(10), bg::isRegistryAvailable)).isFalse();
        }
    }

    /** Registro in memoria che ricorda se è stato chiuso. */
    static final class CloseableRegistryClient extends InMemoryRegistryClient implements AutoCloseable {
        private boolean closed;

        @Override
        public void close() {
            closed = true;
        }
    }

    @Test
    @DisplayName("La chiusura della facciata chiude anche il client passato dall'esterno")
    void closeClosesRegistryClient() {
        var registry = new CloseableRegistryClient();
        BeGrape bg = BeGrape.builder().registry(registry).build();
        assertThat(registry.closed).isFalse();
        bg.close();
        assertThat(registry.closed).isTrue();
    }

    @Test
    @DisplayName("Una chiave privata non valida viene rifiutata senza comparire nell'errore")
    void invalidPrivateKey() {
        String digits = "abcdef12".repeat(8);
        for (String key : List.of("", "0x", "0x12", "0xSEGRETO123", digits.substring(1), digits + "a",
                "0x" + digits.substring(1) + "g", digits + "\n")) {
            var builder = BeGrape.builder().credentials(Optional.of(key));
            assertThatThrownBy(builder::build).isExactlyInstanceOf(BeGrapeException.class).hasNoCause()
                    .hasMessage("La chiave privata indicata non è valida."
                            + " Azione: fornire una chiave di 64 cifre esadecimali, con o senza il prefisso 0x");
        }
    }

    @Test
    @DisplayName("Una chiave privata di 64 cifre esadecimali è accettata con e senza prefisso 0x")
    void validPrivateKey() {
        for (String key : List.of("abcdef12".repeat(8), "0x" + "ABCDEF12".repeat(8))) {
            try (BeGrape bg = BeGrape.builder().credentials(Optional.of(key)).build()) {
                assertThat(bg).isNotNull();
            }
        }
    }

    @Test
    @DisplayName("Un indirizzo del registro non valido viene rifiutato con causa e azione correttiva")
    void invalidRegistryAddress() {
        String digits = "abcdef1234".repeat(4);
        for (String address : new String[]{null, "", "0x", "pippo", digits, "0x" + digits.substring(1), "0x" + digits + "a",
                "0x" + digits.substring(1) + "g", "0x" + digits + "\n"}) {
            var builder = BeGrape.builder().registryAddress(address);
            assertThatThrownBy(builder::build).isExactlyInstanceOf(BeGrapeException.class)
                    .hasMessage("L'indirizzo del registro indicato non è valido."
                            + " Azione: indicare un indirizzo formato da 0x seguito da 40 cifre esadecimali");
        }
    }

    /** rf-05_02: la libreria si usa da un main qualsiasi, senza Maven. */
    static final class SimpleProgram {
        static Status main(String url, String address, String key, Path archive) {
            try (BeGrape bg = BeGrape.builder().nodeUrl(url).registryAddress(address).credentials(Optional.of(key))
                    .archive(new FileSystemArchive(archive)).build()) {
                bg.grantRole(Role.REGISTRANT, AnvilNode.account(0).getAddress());
                bg.grantRole(Role.REPORTER, AnvilNode.account(0).getAddress());
                bg.register(RegistrationRequest.dependency(D, "MIT", List.of()));
                bg.register(RegistrationRequest.dependency(A, "MIT", List.of(D)));
                bg.report(D, "CVE-2026-1", Severity.HIGH);
                return bg.securityStatus(A).status();
            }
        }
    }

    @Test
    @Tag("rf-05_02")
    @Tag("rf-04_05")
    @DisplayName("rf-05_02 rf-04_05 uso da un main senza Maven contro Anvil; senza credenziali solo letture")
    void withoutMaven() {
        try (AnvilNode node = AnvilNode.start()) {
            var admin = AnvilNode.account(0);
            // su un Anvil appena avviato il primo registro ha l'indirizzo predefinito: si usa il secondo
            Web3jRegistryClient.deploy(node.url(), admin, Duration.ofSeconds(30));
            String address = Web3jRegistryClient.deploy(node.url(), admin, Duration.ofSeconds(30));
            assertThat(address).isNotEqualToIgnoringCase(BeGrape.REGISTRY_ADDRESS);
            String key = Numeric.toHexStringWithPrefixZeroPadded(admin.getEcKeyPair().getPrivateKey(), 64);
            assertThat(SimpleProgram.main(node.url(), address, key, dir)).isEqualTo(Status.AFFECTED);
            var scanner = new FakeScanner().with(D, "CVE-2026-1", Severity.HIGH).with(A, "CVE-2", Severity.LOW);
            try (BeGrape reader = BeGrape.builder().nodeUrl(node.url()).registryAddress(address).scanner(scanner).build()) {
                assertThat(reader.securityStatus(A).status()).isEqualTo(Status.AFFECTED);
                assertThat(reader.directDependencies(A)).containsExactly(D);
                assertThat(reader.verifyIntegrity(A).outcome()).isEqualTo(IntegrityOutcome.NOT_VERIFIABLE);
                // la riscansione legge e analizza, ma la segnalazione nuova (CVE-2) non parte
                var summary = reader.rescan();
                assertThat(summary.alreadyPresent()).isEqualTo(1);
                assertThat(summary.newReports()).isZero();
                assertThat(summary.errors()).isEqualTo(1);
                assertThat(reader.isActivelyReported(A, "CVE-2")).isFalse();

                var request = RegistrationRequest.dependency("pkg:maven/x/e@1.0.0", "MIT", List.of());
                assertThatThrownBy(() -> reader.register(request)).isInstanceOf(MissingCredentialsException.class);
                var sbom = new SbomDocument(Optional.empty(), Map.of(request.purl(), "MIT"), Map.of());
                assertThatThrownBy(() -> reader.registerSbom(sbom, Optional.empty())).isInstanceOf(MissingCredentialsException.class);
                assertThatThrownBy(() -> reader.report(A, "CVE-2", Severity.LOW)).isInstanceOf(MissingCredentialsException.class);
                assertThatThrownBy(() -> reader.withdraw(D, "CVE-2026-1")).isInstanceOf(MissingCredentialsException.class);
                assertThatThrownBy(() -> reader.grantRole(Role.REPORTER, admin.getAddress()))
                        .isInstanceOf(MissingCredentialsException.class);
                assertThatThrownBy(() -> reader.revokeRole(Role.REPORTER, admin.getAddress()))
                        .isInstanceOf(MissingCredentialsException.class);
            }
        }
    }
}
