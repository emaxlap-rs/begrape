package it.team34.begrape.registry;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.ComponentAlreadyRegisteredException;
import it.team34.begrape.errors.ComponentNotRegisteredException;
import it.team34.begrape.errors.DependencyNotRegisteredException;
import it.team34.begrape.errors.InvalidIdentifierException;
import it.team34.begrape.errors.MissingCredentialsException;
import it.team34.begrape.errors.NetworkNotAllowedException;
import it.team34.begrape.errors.RegistryUnreachableException;
import it.team34.begrape.errors.ReportNotActiveException;
import it.team34.begrape.errors.UnauthorizedAccountException;
import it.team34.begrape.errors.VulnerabilityAlreadyReportedException;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.registry.contract.BeGrapeLedger;
import it.team34.begrape.testkit.AnvilNode;
import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.Alert;
import it.team34.begrape.types.Component;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.Severity;
import it.team34.begrape.types.VulnerabilityReport;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.web3j.abi.EventEncoder;
import org.web3j.abi.datatypes.Event;
import org.web3j.crypto.Credentials;
import org.web3j.crypto.Hash;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.DefaultBlockParameterName;
import org.web3j.protocol.core.methods.request.EthFilter;
import org.web3j.protocol.core.methods.response.Log;
import org.web3j.protocol.http.HttpService;
import org.web3j.tx.RawTransactionManager;
import org.web3j.tx.gas.StaticGasProvider;
import org.web3j.tx.response.PollingTransactionReceiptProcessor;
import org.web3j.utils.Numeric;

import java.io.IOException;
import java.math.BigInteger;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/** Test del client web3j su un nodo Anvil reale (processo locale o BEGRAPE_NODE_URL): letture, scritture e alert. */
class Web3jRegistryClientTest {

    static final Duration TIMEOUT = Duration.ofSeconds(30);
    static AnvilNode node;
    static String address;
    static Credentials admin = AnvilNode.account(0);
    static Credentials registrant = AnvilNode.account(1);
    static Credentials reporter = AnvilNode.account(2);
    static Web3jRegistryClient reader;
    static Web3jRegistryClient adminClient;
    static Web3jRegistryClient registrantClient;
    static Web3jRegistryClient reporterClient;

    static final String D = "pkg:maven/it.test/d@1.0.0";
    static final String C = "pkg:maven/it.test/c@1.0.0";
    static final String B = "pkg:maven/it.test/b@1.0.0";
    static final String A = "pkg:maven/it.test/a@1.0.0";

    @BeforeAll
    static void start() throws Exception {
        node = AnvilNode.start();
        Web3j setupWeb3j = Web3j.build(new HttpService(node.url()));
        try {
            var gas = new StaticGasProvider(BigInteger.valueOf(2_000_000_000L), BigInteger.valueOf(6_000_000L));
            var receipts = new PollingTransactionReceiptProcessor(setupWeb3j, 200, 150);
            var adminTx = new RawTransactionManager(setupWeb3j, admin, Web3jRegistryClient.CHAIN_ID_ANVIL, receipts);
            var registrantTx = new RawTransactionManager(setupWeb3j, registrant, Web3jRegistryClient.CHAIN_ID_ANVIL, receipts);
            var reporterTx = new RawTransactionManager(setupWeb3j, reporter, Web3jRegistryClient.CHAIN_ID_ANVIL, receipts);

            // Prepara il registro tramite il wrapper del contratto, indipendente dalle scritture del client sotto test.
            BeGrapeLedger asAdmin = BeGrapeLedger.deploy(setupWeb3j, adminTx, gas).send();
            address = asAdmin.getContractAddress();
            asAdmin.grantRole(Hash.sha3(Role.REGISTRANT.contractName().getBytes(StandardCharsets.UTF_8)),
                    registrant.getAddress()).send();
            asAdmin.grantRole(Hash.sha3(Role.REPORTER.contractName().getBytes(StandardCharsets.UTF_8)),
                    reporter.getAddress()).send();

            BeGrapeLedger asRegistrant = BeGrapeLedger.load(address, setupWeb3j, registrantTx, gas);
            asRegistrant.registerBatch(List.of(
                    new BeGrapeLedger.ComponentRegistration(D, "MIT", new byte[32], "", List.of()),
                    new BeGrapeLedger.ComponentRegistration(C, "MIT", new byte[32], "", List.of(Web3jRegistryClient.id(D))),
                    new BeGrapeLedger.ComponentRegistration(B, "MIT", new byte[32], "", List.of(Web3jRegistryClient.id(C)))
            )).send();
            asRegistrant.register(A, "Apache-2.0", Numeric.hexStringToByteArray("ab".repeat(32)),
                    "ipfs://bafyprova", List.of(Web3jRegistryClient.id(B))).send();

            BeGrapeLedger asReporter = BeGrapeLedger.load(address, setupWeb3j, reporterTx, gas);
            asReporter.report(D, IdCodec.encode("CVE-2021-44228"),
                    BigInteger.valueOf(Severity.CRITICAL.ordinal())).send();
        } finally {
            setupWeb3j.shutdown();
        }
        reader = new Web3jRegistryClient(node.url(), address, Optional.empty(), TIMEOUT);
        adminClient = new Web3jRegistryClient(node.url(), address, Optional.of(admin), TIMEOUT);
        registrantClient = new Web3jRegistryClient(node.url(), address, Optional.of(registrant), TIMEOUT);
        reporterClient = new Web3jRegistryClient(node.url(), address, Optional.of(reporter), TIMEOUT);
    }

    @AfterAll
    static void stop() {
        for (var c : new Web3jRegistryClient[]{reader, adminClient, registrantClient, reporterClient}) {
            if (c != null) {
                c.close();
            }
        }
        if (node != null) {
            node.close();
        }
    }

    @Test
    @Tag("rf-06_01")
    @Tag("rf-07_01")
    @Tag("rf-06_06")
    @DisplayName("rf-06_01 rf-07_01 rf-06_06 dati di registrazione letti dal contratto e dai log")
    void component() {
        Component a = reader.component(A).orElseThrow();
        assertThat(a.license()).isEqualTo("Apache-2.0");
        assertThat(a.registrant()).isEqualToIgnoringCase(registrant.getAddress());
        assertThat(a.sbomHash()).contains("ab".repeat(32));
        assertThat(a.sbomRef()).contains("ipfs://bafyprova");
        assertThat(a.dependencies()).containsExactly(B);
        assertThat(a.registeredAt()).isAfter(Instant.EPOCH);
        Component d = reader.component(D).orElseThrow();
        assertThat(d.sbomHash()).isEmpty();
        assertThat(d.sbomRef()).isEmpty();
    }

    @Test
    @Tag("rf-07_06")
    @Tag("rf-07_07")
    @Tag("rf-07_04")
    @DisplayName("rf-07_04 rf-07_06 rf-07_07 letture senza credenziali")
    void reads() {
        assertThat(reader.address()).isEqualTo(address);
        assertThat(reader.isAvailable()).isTrue();
        assertThat(reader.component("pkg:maven/x/ignoto@1")).isEmpty();
        assertThat(reader.directDependencies("pkg:maven/x/ignoto@1")).isEmpty();
        assertThat(reader.directDependencies(B)).containsExactly(C);
        assertThat(reader.directDependencies(B)).containsExactly(C);
        assertThat(reader.directDependents(D)).containsExactly(C);
        assertThat(reader.componentCount()).isGreaterThanOrEqualTo(4);
        assertThat(reader.purlAt(0)).isEqualTo(D);
    }

    @Test
    @Tag("rf-07_07")
    @DisplayName("rf-07_07 segnalazioni e stato attivo letti dal contratto")
    void reports() {
        assertThat(reader.reports(A)).isEmpty();
        assertThat(reader.reports(D)).singleElement().satisfies(r -> {
            assertThat(r.vulnerabilityId()).isEqualTo("CVE-2021-44228");
            assertThat(r.severity()).isEqualTo(Severity.CRITICAL);
            assertThat(r.reporter()).isEqualToIgnoringCase(reporter.getAddress());
            assertThat(r.reportedAt()).isAfter(Instant.EPOCH);
            assertThat(r.withdrawn()).isFalse();
            assertThat(r.withdrawnAt()).isEmpty();
        });
        assertThat(reader.isActivelyReported(D, "CVE-2021-44228")).isTrue();
        assertThat(reader.isActivelyReported(D, "CVE-9999-0000")).isFalse();
    }

    @Test
    @DisplayName("IdCodec codifica e decodifica identificativi ASCII validi tramite bytes32 ed esadecimale")
    void idCodecRoundTrip() {
        byte[] encoded = IdCodec.encode("CVE-2021-44228");
        assertThat(encoded).hasSize(32);
        assertThat(IdCodec.decode(encoded)).isEqualTo("CVE-2021-44228");
        assertThat(IdCodec.decode(Numeric.toHexString(encoded))).isEqualTo("CVE-2021-44228");
        String max = "A".repeat(32);
        assertThat(IdCodec.decode(IdCodec.encode(max))).isEqualTo(max);
    }

    @Test
    @DisplayName("IdCodec rifiuta identificativi nulli, vuoti, troppo lunghi, non ASCII, con spazi o caratteri di controllo")
    void idCodecRejectsInvalidIdentifiers() {
        List<String> invalid = Arrays.asList(
                null, "", "A".repeat(33), "CVE-2021-\u00e9",
                "CVE 2021", " CVE-2021", "CVE-2021 ",
                "CVE\t2021", "CVE\n2021", "CVE\r2021",
                "CVE\u00002021", "CVE\u007f2021", "CVE\u00a02021");
        for (String id : invalid) {
            assertThatThrownBy(() -> IdCodec.encode(id))
                    .as("identificativo non valido: %s", id)
                    .isInstanceOf(InvalidIdentifierException.class)
                    .hasMessageContaining("Azione:");
        }
    }

    @Test
    @Tag("rnf-06")
    @Tag("rf-04_04")
    @DisplayName("rf-04_04 rnf-06 nodo irraggiungibile: isAvailable() restituisce false entro il timeout")
    void unreachable() {
        try (var c = new Web3jRegistryClient("http://127.0.0.1:1", address, Optional.empty(), Duration.ofSeconds(2))) {
            assertThat(c.isAvailable()).isFalse();
            assertThatThrownBy(() -> c.component(A))
                    .isInstanceOf(RegistryUnreachableException.class)
                    .hasMessageContaining("Azione:");
        }
    }

    @Test
    @Tag("rnf-06")
    @Tag("rf-04_04")
    @DisplayName("rf-04_04 rnf-06 isAvailable() restituisce false dopo arresto di Anvil")
    void unavailableAfterStop() throws Exception {
        int port;
        try (var sock = new ServerSocket(0)) {
            port = sock.getLocalPort();
        }
        Process p;
        try {
            p = new ProcessBuilder("anvil", "--port", String.valueOf(port), "--silent", "--chain-id", "31337")
                    .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        } catch (IOException e) {
            AnvilNode.unavailable("Il comando anvil non è disponibile");
            return;
        }
        try (var c = new Web3jRegistryClient("http://127.0.0.1:" + port, address, Optional.empty(), Duration.ofSeconds(2))) {
            await().atMost(Duration.ofSeconds(10)).until(c::isAvailable);
            p.destroy();
            if (!p.waitFor(5, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                p.waitFor(5, TimeUnit.SECONDS);
            }
            assertThat(c.isAvailable()).isFalse();
            assertThatThrownBy(() -> c.component(A))
                    .isInstanceOf(RegistryUnreachableException.class)
                    .hasMessageContaining("Azione:");
        } finally {
            p.destroyForcibly();
        }
    }

    @Test
    @Tag("rnf-25")
    @DisplayName("rnf-25 un nodo con chainId diverso da 31337 viene rifiutato")
    void networkNotAllowed() throws Exception {
        int port;
        try (var sock = new ServerSocket(0)) {
            port = sock.getLocalPort();
        }
        Process p;
        try {
            p = new ProcessBuilder("anvil", "--port", String.valueOf(port), "--silent", "--chain-id", "1")
                    .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
        } catch (IOException e) {
            AnvilNode.unavailable("Il comando anvil non è disponibile");
            return;
        }
        try (var c = new Web3jRegistryClient("http://127.0.0.1:" + port, address, Optional.empty(), TIMEOUT)) {
            await().atMost(Duration.ofSeconds(10))
                    .ignoreExceptionsInstanceOf(RegistryUnreachableException.class)
                    .untilAsserted(() -> assertThatThrownBy(c::isAvailable)
                            .isInstanceOf(NetworkNotAllowedException.class)
                            .hasMessageContaining("chainId 1").hasMessageContaining("31337"));
        } finally {
            p.destroy();
        }
    }

    // --- scritture e sottoscrizione ---

    @Test
    @DisplayName("deploy di un nuovo registro con limite di gas stimato")
    void deployNewRegistry() {
        String other = Web3jRegistryClient.deploy(node.url(), admin, TIMEOUT);
        assertThat(other).startsWith("0x").isNotEqualToIgnoringCase(address);
        try (var c = new Web3jRegistryClient(node.url(), other, Optional.empty(), TIMEOUT)) {
            assertThat(c.isAvailable()).isTrue();
            assertThat(c.componentCount()).isZero();
        }
    }

    @Test
    @Tag("rf-04_05")
    @DisplayName("rf-04_05 senza credenziali ogni scrittura è rifiutata prima di contattare il nodo")
    void withoutCredentials() {
        assertThatThrownBy(() -> reader.register(RegistrationRequest.dependency("pkg:maven/x/y@1", "", List.of())))
                .isInstanceOf(MissingCredentialsException.class).hasMessageContaining("Azione:");
        assertThatThrownBy(() -> reader.report(D, "CVE-1", Severity.HIGH))
                .isInstanceOf(MissingCredentialsException.class);
        assertThatThrownBy(() -> reader.registerBatch(List.of(
                RegistrationRequest.dependency("pkg:maven/x/y@1", "", List.of()))))
                .isInstanceOf(MissingCredentialsException.class);
        assertThat(reader.registerBatch(List.of())).isZero();
    }

    @Test
    @Tag("rf-06_02")
    @Tag("rf-06_03")
    @Tag("rf-06_07")
    @Tag("rf-05_03")
    @DisplayName("rf-05_03 rf-06_02 rf-06_03 rf-06_07 rifiuti del registro come eccezioni, lotto idempotente")
    void rejections() {
        assertThatThrownBy(() -> registrantClient.register(RegistrationRequest.dependency(D, "MIT", List.of())))
                .isInstanceOf(ComponentAlreadyRegisteredException.class).hasMessageContaining(D);
        assertThatThrownBy(() -> registrantClient.registerBatch(List.of(
                RegistrationRequest.dependency("pkg:maven/x/nuovo@1", "", List.of("pkg:maven/x/manca@1")))))
                .isInstanceOf(DependencyNotRegisteredException.class).hasMessageContaining("pkg:maven/x/manca@1");
        assertThat(registrantClient.registerBatch(List.of(RegistrationRequest.dependency(D, "MIT", List.of()))))
                .isZero();
        assertThatThrownBy(() -> reporterClient.register(RegistrationRequest.dependency("pkg:maven/x/z@1", "", List.of())))
                .isInstanceOf(UnauthorizedAccountException.class).hasMessageContaining("REGISTRANT_ROLE");
        assertThatThrownBy(() -> reporterClient.report("pkg:maven/x/ignoto@1", "CVE-1", Severity.HIGH))
                .isInstanceOf(ComponentNotRegisteredException.class);
        assertThatThrownBy(() -> registrantClient.grantRole(Role.REPORTER, registrant.getAddress()))
                .isInstanceOf(UnauthorizedAccountException.class).hasMessageContaining("DEFAULT_ADMIN_ROLE");
    }

    @Test
    @Tag("rf-08_01")
    @Tag("rf-08_04")
    @Tag("rf-08_07")
    @Tag("rf-08_10")
    @Tag("rf-09_01")
    @Tag("rf-09_02")
    @DisplayName("rf-08_* rf-09_* segnalazione, alert con origine e gravità, doppia segnalazione, ritiro")
    void reportAndAlerts() {
        // si segnala C (non D) per non toccare le segnalazioni lette dal test reports()
        String cve = "CVE-2022-22965";
        List<Alert> received = new CopyOnWriteArrayList<>();
        try (var subscription = reader.subscribe(Set.of(A, B), received::add)) {
            reporterClient.report(C, cve, Severity.CRITICAL);
            await().atMost(Duration.ofSeconds(10)).until(() -> received.size() == 2);
        }
        assertThat(received).extracting(Alert::affected).containsExactlyInAnyOrder(A, B);
        assertThat(received).allSatisfy(a -> {
            assertThat(a.origin()).isEqualTo(C);
            assertThat(a.vulnerabilityId()).isEqualTo(cve);
            assertThat(a.severity()).isEqualTo(Severity.CRITICAL);
            assertThat(a.transactionHash()).startsWith("0x");
            assertThat(a.block()).isPositive();
        });
        assertThat(reader.isActivelyReported(C, cve)).isTrue();
        assertThatThrownBy(() -> reporterClient.report(C, cve, Severity.HIGH))
                .isInstanceOf(VulnerabilityAlreadyReportedException.class).hasMessageContaining(C);
        assertThatThrownBy(() -> adminClient.withdraw(C, cve)).isInstanceOf(UnauthorizedAccountException.class);
        reporterClient.withdraw(C, cve);
        assertThat(reader.reports(C)).singleElement().satisfies(r -> {
            assertThat(r.withdrawn()).isTrue();
            assertThat(r.withdrawnAt()).isPresent();
            assertThat(r.severity()).isEqualTo(Severity.CRITICAL);
            assertThat(r.reporter()).isEqualToIgnoringCase(reporter.getAddress());
        });
        assertThatThrownBy(() -> reporterClient.withdraw(C, cve)).isInstanceOf(ReportNotActiveException.class);
        reporterClient.report(C, cve, Severity.LOW);
        assertThat(reader.reports(C)).extracting(VulnerabilityReport::withdrawn).containsExactly(true, false);
        assertThat(reader.isActivelyReported(C, cve)).isTrue();
    }

    @Test
    @Tag("rf-08_10")
    @Tag("rf-05_03")
    @Tag("rnf-17")
    @DisplayName("rf-08_10 rnf-17 registro simulato e contratto rifiutano i ritiri con gli stessi errori e lo stesso storico")
    void withdrawalMatchesInMemoryRegistry() {
        List<String> expected = List.of(
                "segnalazione inesistente: ReportNotActiveException",
                "attiva, account senza ruolo: UnauthorizedAccountException (REPORTER_ROLE)",
                "attiva, senza credenziali: MissingCredentialsException",
                "attiva, altro segnalatore: UnauthorizedAccountException (segnalatore originale)",
                "storico: [HIGH primo attiva]",
                "ritiro valido: riuscito",
                "storico: [HIGH primo ritirata]",
                "ritirata, segnalatore originale: ReportNotActiveException",
                "ritirata, altro segnalatore: UnauthorizedAccountException (segnalatore originale)",
                "ritirata, account senza ruolo: UnauthorizedAccountException (REPORTER_ROLE)",
                "storico: [HIGH primo ritirata]",
                "nuova segnalazione dell'altro segnalatore: riuscito",
                "di nuovo attiva, primo segnalatore: UnauthorizedAccountException (segnalatore originale)",
                "storico: [HIGH primo ritirata, LOW altro attiva]",
                "ritiro della nuova segnalazione: riuscito",
                "di nuovo ritirata, primo segnalatore: UnauthorizedAccountException (segnalatore originale)",
                "storico: [HIGH primo ritirata, LOW altro ritirata]");

        // l'account 3 è riservato al test roles(), che conta gli eventi sui suoi ruoli
        Credentials other = AnvilNode.account(4);
        adminClient.grantRole(Role.REPORTER, other.getAddress());
        try (var otherClient = new Web3jRegistryClient(node.url(), address, Optional.of(other), TIMEOUT)) {
            assertThat(withdrawalOutcomes(registrantClient, reporterClient, otherClient, reader, reporter.getAddress()))
                    .as("contratto su Anvil").isEqualTo(expected);
        }

        InMemoryRegistryClient simulated = new InMemoryRegistryClient().withRole(Role.REGISTRANT, "0xregistrant")
                .withRole(Role.REPORTER, "0xreporter").withRole(Role.REPORTER, "0xother");
        assertThat(withdrawalOutcomes(simulated.view("0xregistrant"), simulated.view("0xreporter"),
                simulated.view("0xother"), simulated.view(null), "0xreporter"))
                .as("registro simulato").isEqualTo(expected);
        // una registrazione, due segnalazioni e due ritiri: i tentativi rifiutati non contano
        assertThat(simulated.transactions()).isEqualTo(5);
    }

    /** Esegue la stessa sequenza di ritiri su un registro qualsiasi; {@code registrant} non ha il ruolo REPORTER. */
    private static List<String> withdrawalOutcomes(RegistryClient registrant, RegistryClient first, RegistryClient other,
                                                   RegistryClient withoutCredentials, String firstAddress) {
        String purl = "pkg:maven/it.test/ritiri@1.0.0";
        String cve = "CVE-2023-0102";
        registrant.register(RegistrationRequest.dependency(purl, "MIT", List.of()));
        List<String> outcomes = new ArrayList<>();
        outcomes.add(outcome("segnalazione inesistente", () -> first.withdraw(purl, cve)));
        first.report(purl, cve, Severity.HIGH);
        outcomes.add(outcome("attiva, account senza ruolo", () -> registrant.withdraw(purl, cve)));
        outcomes.add(outcome("attiva, senza credenziali", () -> withoutCredentials.withdraw(purl, cve)));
        outcomes.add(outcome("attiva, altro segnalatore", () -> other.withdraw(purl, cve)));
        outcomes.add(history(first, purl, firstAddress));
        outcomes.add(outcome("ritiro valido", () -> first.withdraw(purl, cve)));
        outcomes.add(history(first, purl, firstAddress));
        outcomes.add(outcome("ritirata, segnalatore originale", () -> first.withdraw(purl, cve)));
        outcomes.add(outcome("ritirata, altro segnalatore", () -> other.withdraw(purl, cve)));
        outcomes.add(outcome("ritirata, account senza ruolo", () -> registrant.withdraw(purl, cve)));
        outcomes.add(history(first, purl, firstAddress));
        outcomes.add(outcome("nuova segnalazione dell'altro segnalatore", () -> other.report(purl, cve, Severity.LOW)));
        outcomes.add(outcome("di nuovo attiva, primo segnalatore", () -> first.withdraw(purl, cve)));
        outcomes.add(history(first, purl, firstAddress));
        outcomes.add(outcome("ritiro della nuova segnalazione", () -> other.withdraw(purl, cve)));
        outcomes.add(outcome("di nuovo ritirata, primo segnalatore", () -> first.withdraw(purl, cve)));
        outcomes.add(history(first, purl, firstAddress));
        return outcomes;
    }

    private static String outcome(String step, Runnable operation) {
        try {
            operation.run();
            return step + ": riuscito";
        } catch (BeGrapeException e) {
            // i due casi di UnauthorizedAccountException si distinguono solo dal messaggio
            String detail = Stream.of("REPORTER_ROLE", "segnalatore originale").filter(e.reason()::contains)
                    .map(text -> " (" + text + ")").collect(Collectors.joining());
            return step + ": " + e.getClass().getSimpleName() + detail;
        }
    }

    private static String history(RegistryClient registry, String purl, String firstAddress) {
        return "storico: " + registry.reports(purl).stream().map(r -> {
            assertThat(r.withdrawnAt().isPresent()).isEqualTo(r.withdrawn());
            return r.severity() + (r.reporter().equalsIgnoreCase(firstAddress) ? " primo " : " altro ")
                    + (r.withdrawn() ? "ritirata" : "attiva");
        }).toList();
    }

    @Test
    @Tag("rf-09_01")
    @DisplayName("rf-09_01 un errore del ricevitore non chiude la sottoscrizione")
    void listenerErrorKeepsSubscription() {
        String leaf = "pkg:maven/it.test/foglia@1.0.0";
        String root = "pkg:maven/it.test/radice@1.0.0";
        registrantClient.registerBatch(List.of(
                RegistrationRequest.dependency(leaf, "MIT", List.of()),
                RegistrationRequest.dependency(root, "MIT", List.of(leaf))));
        List<String> received = new CopyOnWriteArrayList<>();
        try (var subscription = reader.subscribe(Set.of(root), alert -> {
            received.add(alert.vulnerabilityId());
            if (received.size() == 1) {
                throw new IllegalStateException("errore di prova");
            }
        })) {
            reporterClient.report(leaf, "CVE-2020-0001", Severity.HIGH);
            await().atMost(Duration.ofSeconds(10)).until(() -> received.size() == 1);
            reporterClient.report(leaf, "CVE-2020-0002", Severity.HIGH);
            await().atMost(Duration.ofSeconds(10)).until(() -> received.size() == 2);
        }
        assertThat(received).containsExactly("CVE-2020-0001", "CVE-2020-0002");
    }

    @Test
    @Tag("rf-13_01")
    @Tag("rf-13_02")
    @Tag("rf-12_03")
    @DisplayName("rf-13_01 rf-13_02 rf-12_03 concessione e revoca da parte dell'amministratore, con account e momento")
    void roles() throws Exception {
        Credentials other = AnvilNode.account(3);
        adminClient.grantRole(Role.REGISTRANT, other.getAddress());
        try (var c = new Web3jRegistryClient(node.url(), address, Optional.of(other), TIMEOUT)) {
            c.register(RegistrationRequest.dependency("pkg:maven/x/da-altro@1", "", List.of()));
            adminClient.revokeRole(Role.REGISTRANT, other.getAddress());
            assertThatThrownBy(() -> c.register(RegistrationRequest.dependency("pkg:maven/x/da-altro@2", "", List.of())))
                    .isInstanceOf(UnauthorizedAccountException.class);
        }
        assertThat(reader.component("pkg:maven/x/da-altro@1")).isPresent();

        Instant granted = roleChangeTime(BeGrapeLedger.ROLEGRANTED_EVENT, other.getAddress());
        Instant revoked = roleChangeTime(BeGrapeLedger.ROLEREVOKED_EVENT, other.getAddress());
        assertThat(granted).isAfter(Instant.EPOCH);
        assertThat(revoked).isAfterOrEqualTo(granted);
    }

    /** Controlla che l'evento sull'account sia uno solo, eseguito dall'amministratore; il momento è quello del blocco. */
    private static Instant roleChangeTime(Event event, String account) throws IOException {
        Web3j web3j = Web3j.build(new HttpService(node.url()));
        try {
            var filter = new EthFilter(DefaultBlockParameterName.EARLIEST, DefaultBlockParameterName.LATEST, address);
            filter.addSingleTopic(EventEncoder.encode(event)).addNullTopic().addSingleTopic(topic(account));
            var logs = web3j.ethGetLogs(filter).send().getLogs();
            assertThat(logs).hasSize(1);
            Log log = (Log) logs.get(0).get();
            assertThat(log.getTopics().get(3)).isEqualTo(topic(admin.getAddress()));
            return Instant.ofEpochSecond(web3j.ethGetBlockByHash(log.getBlockHash(), false).send().getBlock()
                    .getTimestamp().longValueExact());
        } finally {
            web3j.shutdown();
        }
    }

    private static String topic(String account) {
        return Numeric.toHexStringWithPrefixZeroPadded(Numeric.toBigInt(account), 64);
    }
}
