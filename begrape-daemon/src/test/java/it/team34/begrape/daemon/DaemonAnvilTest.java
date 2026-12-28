package it.team34.begrape.daemon;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.MissingCredentialsException;
import it.team34.begrape.registry.Web3jRegistryClient;
import it.team34.begrape.testkit.AnvilNode;
import it.team34.begrape.types.Alert;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.web3j.crypto.Credentials;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

/** Demone contro un Anvil reale: catena di 4 livelli A → B → C → D e un alert per ciascun componente. */
class DaemonAnvilTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(30);
    private static final Duration ALERT_WAIT = Duration.ofSeconds(15);
    private static final String D = "pkg:maven/it.test.daemon/d@1.0.0";
    private static final String C = "pkg:maven/it.test.daemon/c@1.0.0";
    private static final String B = "pkg:maven/it.test.daemon/b@1.0.0";
    private static final String A = "pkg:maven/it.test.daemon/a@1.0.0";
    private static final List<String> CHAIN = List.of(D, C, B, A);

    @TempDir
    Path dir;

    @Test
    @Tag("rf-08_03")
    @Tag("rf-09_01")
    @Tag("rf-09_02")
    @Tag("rf-09_03")
    @Tag("rnf-31")
    @DisplayName("rf-08_03 rf-09_01 rf-09_02 rf-09_03 rnf-31 il demone, senza chiavi, inoltra da Anvil un alert per ogni livello della catena")
    void forwardsAlertForEveryLevel() throws Exception {
        // account di prova derivati dal mnemonico pubblico di Anvil, uno per ruolo
        Credentials admin = AnvilNode.account(0);
        Credentials registrant = AnvilNode.account(1);
        Credentials reporter = AnvilNode.account(2);
        try (AnvilNode node = AnvilNode.start()) {
            String address = Web3jRegistryClient.deploy(node.url(), admin, TIMEOUT);
            try (var adminClient = client(node, address, admin);
                 var registrantClient = client(node, address, registrant);
                 var reporterClient = client(node, address, reporter)) {
                adminClient.grantRole(Role.REGISTRANT, registrant.getAddress());
                adminClient.grantRole(Role.REPORTER, reporter.getAddress());
                registerChain(registrantClient);

                var stdout = new ByteArrayOutputStream();
                var stderr = new ByteArrayOutputStream();
                var daemonClient = new AtomicReference<Web3jRegistryClient>();
                Set<Thread> threadsBefore = clientThreads();
                Set<Thread> daemonThreads;
                try (var subscription = Main.start(configuration(node, address), conf -> {
                    daemonClient.set(new Web3jRegistryClient(conf.nodeUrl(), conf.registryAddress(),
                            Optional.empty(), conf.timeout()));
                    return daemonClient.get();
                }, new PrintStream(stdout, true, StandardCharsets.UTF_8),
                        new PrintStream(stderr, true, StandardCharsets.UTF_8))) {
                    assertThatThrownBy(() -> daemonClient.get().report(D, "CVE-2026-0000", Severity.HIGH))
                            .isInstanceOf(MissingCredentialsException.class);

                    reporterClient.report(D, "CVE-2026-0001", Severity.HIGH);
                    await().atMost(ALERT_WAIT).until(() -> lines(stdout).size() >= CHAIN.size());
                    daemonThreads = clientThreads();
                    daemonThreads.removeAll(threadsBefore);
                }

                assertAlerts(lines(stdout));
                assertThat(stderr.toString(StandardCharsets.UTF_8))
                        .contains("in ascolto su " + node.url()).doesNotContain("non inoltrato");

                // Chiusura: i thread del client terminano e una nuova segnalazione non raggiunge più il demone.
                assertThat(daemonThreads).isNotEmpty();
                await().atMost(ALERT_WAIT).until(() -> daemonThreads.stream().noneMatch(Thread::isAlive));
                List<Alert> control = new CopyOnWriteArrayList<>();
                try (var subscription = adminClient.subscribe(Set.copyOf(CHAIN), control::add)) {
                    reporterClient.report(D, "CVE-2026-0002", Severity.LOW);
                    await().atMost(ALERT_WAIT).until(() -> control.stream()
                            .filter(a -> a.vulnerabilityId().equals("CVE-2026-0002")).count() == CHAIN.size());
                }
                assertThat(lines(stdout)).hasSize(CHAIN.size());
            }
        }
    }

    @Test
    @Tag("rf-09_01")
    @Tag("rnf-16")
    @DisplayName("rf-09_01 rnf-16 senza il contratto all'indirizzo indicato il demone non parte e dice causa e azione")
    void refusesToStartWithoutContract() throws Exception {
        try (AnvilNode node = AnvilNode.start()) {
            String empty = "0x" + "1".repeat(40);
            var stderr = new ByteArrayOutputStream();
            assertThatThrownBy(() -> Main.start(configuration(node, empty), conf -> new Web3jRegistryClient(conf.nodeUrl(),
                    conf.registryAddress(), Optional.empty(), conf.timeout()), System.out, new PrintStream(stderr, true, StandardCharsets.UTF_8)))
                    .isInstanceOf(BeGrapeException.class).hasMessageContaining(empty)
                    .hasMessageContaining("nessun contratto").hasMessageContaining("Azione:");
            assertThat(stderr.toString(StandardCharsets.UTF_8)).doesNotContain("in ascolto");
        }
    }

    private static Web3jRegistryClient client(AnvilNode node, String address, Credentials credentials) {
        return new Web3jRegistryClient(node.url(), address, Optional.of(credentials), TIMEOUT);
    }

    /** Registra la catena dalle foglie e la rilegge dal contratto. */
    private static void registerChain(Web3jRegistryClient registrant) {
        List<RegistrationRequest> batch = new ArrayList<>();
        for (int i = 0; i < CHAIN.size(); i++) {
            batch.add(RegistrationRequest.dependency(CHAIN.get(i), "MIT",
                    i == 0 ? List.of() : List.of(CHAIN.get(i - 1))));
        }
        assertThat(registrant.registerBatch(batch)).isEqualTo(CHAIN.size());
        assertThat(registrant.componentCount()).isEqualTo(CHAIN.size());
        assertThat(registrant.directDependencies(D)).isEmpty();
        for (int i = 1; i < CHAIN.size(); i++) {
            assertThat(registrant.directDependencies(CHAIN.get(i))).containsExactly(CHAIN.get(i - 1));
        }
    }

    private DaemonConfiguration configuration(AnvilNode node, String address) throws Exception {
        Path file = dir.resolve("daemon.properties");
        Files.writeString(file, "nodeUrl=" + node.url() + "\nregistryAddress=" + address
                + "\npurl.watched=" + String.join(",", CHAIN) + "\nchannel=log\n");
        return DaemonConfiguration.read(file, Map.of());
    }

    private static void assertAlerts(List<String> lines) throws Exception {
        List<String> affected = new ArrayList<>();
        for (String line : lines) {
            JsonNode alert = new ObjectMapper().readTree(line);
            affected.add(alert.get("affected").asText());
            assertThat(alert.get("origin").asText()).isEqualTo(D);
            assertThat(alert.get("vulnerabilityId").asText()).isEqualTo("CVE-2026-0001");
            assertThat(alert.get("severity").asText()).isEqualTo("high");
            assertThat(alert.get("block").asLong()).isPositive();
            assertThat(alert.get("transaction").asText()).startsWith("0x");
        }
        assertThat(affected).containsExactlyInAnyOrderElementsOf(CHAIN);
    }

    private static List<String> lines(ByteArrayOutputStream output) {
        return output.toString(StandardCharsets.UTF_8).lines().toList();
    }

    /** Thread di Web3jRegistryClient ancora in vita. */
    private static Set<Thread> clientThreads() {
        return Thread.getAllStackTraces().keySet().stream()
                .filter(t -> t.getName().equals("begrape-web3j")).collect(Collectors.toSet());
    }
}
