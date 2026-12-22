package it.team34.begrape.errors;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class BeGrapeExceptionTest {

    private static final String PURL = "pkg:maven/x/a@1";
    private static final String CVE = "CVE-2021-44228";

    @Test
    @Tag("rnf-16")
    @DisplayName("rnf-16 ogni messaggio d'errore riporta la causa e l'azione correttiva")
    void messageFormat() {
        List<BeGrapeException> errors = List.of(
                new ArchiveUnreachableException("http://ipfs"),
                new ComponentAlreadyRegisteredException(PURL),
                new ComponentNotRegisteredException(PURL),
                new DependencyNotRegisteredException(PURL),
                new IncompatibleScannerException("Grype assente"),
                new InvalidIdentifierException("è"),
                new InvalidPurlException("ciao"),
                new InvalidSbomException("SBOM illeggibile", null),
                new MissingCredentialsException("register"),
                new NetworkNotAllowedException(1),
                new RegistryUnreachableException("http://node"),
                new ReportNotActiveException(PURL, CVE),
                new UnauthorizedAccountException("0x1", "manca il ruolo"),
                new VulnerabilityAlreadyReportedException(PURL, CVE));

        assertThat(errors).allSatisfy(e -> {
            assertThat(e.reason()).isNotBlank();
            assertThat(e.correctiveAction()).isNotBlank();
            assertThat(e).hasMessage(e.reason() + ". Azione: " + e.correctiveAction());
        });
    }

    @Test
    @Tag("rnf-16")
    @DisplayName("rnf-16 i servizi non raggiungibili conservano la causa e indicano i parametri da correggere")
    void unreachableServices() {
        Throwable cause = new RuntimeException("timeout");

        assertThat(new RegistryUnreachableException("http://node", cause)).hasCause(cause)
                .hasMessageContaining("begrape.nodeUrl / BEGRAPE_NODE_URL");
        assertThat(new ArchiveUnreachableException("http://ipfs", cause)).hasCause(cause)
                .hasMessageContaining("begrape.ipfsUrl / BEGRAPE_IPFS_URL");
    }
}
