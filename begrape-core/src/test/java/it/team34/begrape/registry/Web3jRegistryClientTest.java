package it.team34.begrape.registry;

import it.team34.begrape.errors.InvalidIdentifierException;
import it.team34.begrape.errors.NetworkNotAllowedException;
import it.team34.begrape.errors.RegistryUnreachableException;
import it.team34.begrape.registry.contract.BeGrapeLedger;
import it.team34.begrape.testkit.AnvilNode;
import it.team34.begrape.types.Component;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.Severity;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.web3j.crypto.Credentials;
import org.web3j.crypto.Hash;
import org.web3j.protocol.Web3j;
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
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/** Test di lettura del client web3j su un nodo Anvil reale (processo locale o BEGRAPE_NODE_URL). */
class Web3jRegistryClientTest {

    static final Duration TIMEOUT = Duration.ofSeconds(30);
    static AnvilNode node;
    static String address;
    static Credentials admin = AnvilNode.account(0);
    static Credentials registrant = AnvilNode.account(1);
    static Credentials reporter = AnvilNode.account(2);
    static Web3jRegistryClient reader;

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

            // Prepara il registro tramite il wrapper del contratto (le scritture del client sono nella #28).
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
    }

    @AfterAll
    static void stop() {
        if (reader != null) {
            reader.close();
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
            Assumptions.abort("anvil non disponibile: test di arresto del nodo saltato");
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
            Assumptions.abort("anvil non disponibile: test sul chainId saltato");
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
}
