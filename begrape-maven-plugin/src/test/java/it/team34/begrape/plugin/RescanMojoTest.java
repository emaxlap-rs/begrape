package it.team34.begrape.plugin;

import it.team34.begrape.errors.RegistryUnreachableException;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.SbomArchive;
import it.team34.begrape.interfaces.Scanner;
import it.team34.begrape.testkit.FakeScanner;
import it.team34.begrape.testkit.InMemoryArchive;
import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.Severity;
import org.apache.maven.plugin.MojoExecutionException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

public class RescanMojoTest {
    static final String LOG = "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar";
    static final String KEY = "5e".repeat(32); // fittizia, generata per il test

    final InMemoryRegistryClient registryClient = new InMemoryRegistryClient()
            .withRole(Role.REGISTRANT, "0xr").withRole(Role.REPORTER, "0xs");
    final FakeScanner scanner = new FakeScanner().with(LOG, "CVE-2021-44228", Severity.CRITICAL);

    RescanMojo mojo(Map<String, String> env) {
        var m = new RescanMojo();
        m.env = env;
        m.factory = new AdapterFactory() {
            @Override
            public RegistryClient registry(Optional<String> key) {
                return registryClient.view(key.isPresent() ? "0xs" : null);
            }

            @Override
            public SbomArchive archive() {
                return new InMemoryArchive();
            }

            @Override
            public Scanner scanner() {
                return scanner;
            }
        };
        return m;
    }

    @Test
    @Tag("rf-14_01")
    @DisplayName("rf-14_01 il goal rescan segnala le nuove vulnerabilità dei componenti registrati, senza progetto")
    void rescan() throws Exception {
        registryClient.asAccount("0xr").register(RegistrationRequest.dependency(LOG, "", List.of()));
        mojo(Map.of("BEGRAPE_REPORTER_KEY", KEY)).execute();
        assertThat(registryClient.isActivelyReported(LOG, "CVE-2021-44228")).isTrue();
        mojo(Map.of("BEGRAPE_REPORTER_KEY", KEY)).execute(); // idempotente
        assertThat(registryClient.reports(LOG)).hasSize(1);
    }

    @Test
    @Tag("rf-04_03")
    @DisplayName("rf-04_03 senza chiave del segnalatore: errore che nomina il parametro")
    void missingKey() {
        assertThatThrownBy(() -> mojo(Map.of()).execute()).isInstanceOf(MojoExecutionException.class)
                .hasMessageContaining("begrape.reporterKeyFile").hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rf-04_04")
    @DisplayName("rf-04_04 registro irraggiungibile: errore con causa e azione")
    void unreachableRegistry() {
        registryClient.unreachable();
        assertThatThrownBy(() -> mojo(Map.of("BEGRAPE_REPORTER_KEY", KEY)).execute())
                .isInstanceOf(MojoExecutionException.class)
                .hasCauseInstanceOf(RegistryUnreachableException.class)
                .hasMessageContaining("begrape.nodeUrl");
    }

    @Test
    @Tag("rf-14_01")
    @DisplayName("rf-14_01 segnalazioni rifiutate dal registro: il goal fallisce")
    void rejectedReports() {
        registryClient.asAccount("0xr").register(RegistrationRequest.dependency(LOG, "", List.of()));
        registryClient.asAccount(InMemoryRegistryClient.ADMIN).revokeRole(Role.REPORTER, "0xs");
        assertThatThrownBy(() -> mojo(Map.of("BEGRAPE_REPORTER_KEY", KEY)).execute())
                .isInstanceOf(MojoExecutionException.class).hasMessageContaining("Azione:")
                .hasMessageContaining("1 su 1");
    }

    @Test
    @Tag("rf-14_02")
    @DisplayName("rf-14_02 senza progetto la chiave può stare sotto la cartella corrente; dentro un progetto no")
    void keyFileUnderCurrentFolder() throws Exception {
        Path key = Files.writeString(Path.of("target", "rescan-key"), KEY);
        var m = mojo(Map.of());
        m.reporterKeyFile = key.toString();
        m.execute();
        m.projectDir = new File("").getAbsoluteFile();
        assertThatThrownBy(m::execute).isInstanceOf(MojoExecutionException.class)
                .hasMessageContaining("dentro il progetto");
    }

    @Test
    @Tag("rnf-16")
    @DisplayName("rnf-16 Grype assente: errore che nomina il parametro")
    void missingScanner() {
        scanner.absent();
        assertThatThrownBy(() -> mojo(Map.of("BEGRAPE_REPORTER_KEY", KEY)).execute())
                .isInstanceOf(MojoExecutionException.class).hasMessageContaining("begrape.grypePath");
    }
}
