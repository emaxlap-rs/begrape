package it.team34.begrape.plugin;

import it.team34.begrape.archive.FileSystemArchive;
import it.team34.begrape.registry.Web3jRegistryClient;
import it.team34.begrape.sbom.SbomReader;
import it.team34.begrape.sbom.SbomWriter;
import it.team34.begrape.scanner.GrypeScanner;
import it.team34.begrape.service.RegistrationService;
import it.team34.begrape.testkit.AnvilNode;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.Severity;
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
 * rnf-01: tempo aggiunto da BeGrape a {@code mvn verify} con 100 componenti già registrati, Anvil locale e Grype reale.
 * Si misurano la scrittura e la rilettura della SBOM e {@link VerificationFlow} (registro, Grype, report, decisione).
 * Restano fuori la risoluzione delle dipendenze e la lettura delle licenze dai POM.
 */
class PerformanceIT {

    private static final Duration LIMIT = Duration.ofSeconds(30);
    private static final int COMPONENTS = 100;
    private static final String GROUP = "pkg:maven/it.team34.performance/";

    @TempDir
    Path dir;

    @Test
    @Tag("rnf-01")
    @DisplayName("rnf-01 verifica di 100 componenti già registrati in ≤ 30 s")
    void hundredComponents() throws Exception {
        String grypePath = System.getenv().getOrDefault("BEGRAPE_GRYPE_PATH", PluginConfiguration.DEFAULT_GRYPE_PATH);
        Assumptions.assumeTrue(new GrypeScanner(Path.of(grypePath), LIMIT).isAvailable(), "Grype non installato");
        try (AnvilNode node = AnvilNode.start()) {
            SbomDocument sbom = randomSbom();
            String registryAddress = registerAll(node, sbom);
            var config = new PluginConfiguration(Severity.HIGH, node.url(), registryAddress, true, grypePath,
                    dir.toUri().toString(), LIMIT, Optional.empty(), Optional.empty());

            long start = System.nanoTime();
            byte[] bom = SbomWriter.write(sbom);
            SbomDocument reread = new SbomReader(warning -> { }).read(bom);
            var outcome = new VerificationFlow(config, AdapterFactory.real(config), silent()).run(reread, bom);
            Duration elapsed = Duration.ofNanos(System.nanoTime() - start);

            // la misura vale solo se registro e Grype hanno lavorato davvero su tutti i componenti
            assertThat(reread.purl()).hasSize(COMPONENTS + 1);
            assertThat(outcome.notRegistered()).isEmpty();
            assertThat(outcome.notScanned()).isEmpty();
            assertThat(outcome.lines()).anyMatch(l -> l.id().equals("CVE-2026-0001"));
            assertThat(outcome.failed()).isFalse();

            String result = "rnf-01: verifica di " + (COMPONENTS + 1) + " componenti registrati (" + COMPONENTS
                    + " + progetto) in " + elapsed.toMillis() + " ms";
            System.out.println(result);
            Path file = Path.of("target", "performance-rnf-01.txt");
            Files.createDirectories(file.getParent());
            Files.writeString(file, result + System.lineSeparator());
            assertThat(elapsed).isLessThanOrEqualTo(LIMIT);
        }
    }

    /** Grafo casuale con seme fisso: fino a 3 dipendenze verso componenti precedenti, più il progetto in cima. */
    private static SbomDocument randomSbom() {
        Random random = new Random(42);
        Map<String, String> licenses = new LinkedHashMap<>();
        Map<String, List<String>> edges = new LinkedHashMap<>();
        List<String> nodes = new ArrayList<>();
        String project = GROUP + "app@1.0.0?type=jar";
        licenses.put(project, "Apache-2.0");
        for (int i = 0; i < COMPONENTS; i++) {
            String purl = GROUP + "c" + i + "@1.0.0?type=jar";
            List<String> dependencies = new ArrayList<>();
            for (int k = 0; k < 3 && !nodes.isEmpty(); k++) {
                String dependency = nodes.get(random.nextInt(nodes.size()));
                if (!dependencies.contains(dependency)) {
                    dependencies.add(dependency);
                }
            }
            licenses.put(purl, "MIT");
            edges.put(purl, dependencies);
            nodes.add(purl);
        }
        edges.put(project, nodes.subList(COMPONENTS - 20, COMPONENTS));
        return new SbomDocument(Optional.of(project), licenses, edges);
    }

    /** Distribuisce un registro nuovo, registra tutti i componenti e ne segnala uno; restituisce l'indirizzo. */
    private String registerAll(AnvilNode node, SbomDocument sbom) {
        var admin = AnvilNode.account(0);
        String address = Web3jRegistryClient.deploy(node.url(), admin, LIMIT);
        try (var client = new Web3jRegistryClient(node.url(), address, Optional.of(admin), LIMIT)) {
            client.grantRole(Role.REGISTRANT, admin.getAddress());
            client.grantRole(Role.REPORTER, admin.getAddress());
            new RegistrationService(client, new FileSystemArchive(dir), warning -> { })
                    .registerSbom(sbom, Optional.of(SbomWriter.write(sbom)));
            client.report(GROUP + "c0@1.0.0?type=jar", "CVE-2026-0001", Severity.MEDIUM);
        }
        return address;
    }

    private static Output silent() {
        return new Output() {
            @Override
            public void info(String message) {
            }

            @Override
            public void warning(String message) {
            }
        };
    }
}
