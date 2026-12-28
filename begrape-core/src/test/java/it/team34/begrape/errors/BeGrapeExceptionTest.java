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

    @Test
    @Tag("rnf-16")
    @DisplayName("rnf-16 il messaggio sull'identificativo cita tutte le cause di rifiuto e l'azione correttiva")
    void invalidIdentifierMessage() {
        var e = new InvalidIdentifierException("CVE 2021");

        assertThat(e.reason()).contains("\"CVE 2021\"", "nullo", "vuoto", "supera 32 caratteri",
                "caratteri non ASCII", "caratteri di controllo", "spazi non consentiti");
        // CVE e GHSA sono esempi: sono ammesse anche altre famiglie
        assertThat(e.correctiveAction()).contains("da 1 a 32 caratteri ASCII stampabili", "senza spazi",
                "per esempio", "CVE-2021-44228", "GHSA-jfh8-c2jp-5v3q", "PYSEC-2021-19");
        assertThat(e).hasMessage(e.reason() + ". Azione: " + e.correctiveAction());
        assertThat(new InvalidIdentifierException(null)).hasMessageContaining("\"null\"");
    }

    @Test
    @Tag("rnf-16")
    @DisplayName("rnf-16 i caratteri di controllo dell'identificativo compaiono nel messaggio solo come sequenze di escape")
    void invalidIdentifierEscapesControlCharacters() {
        String id = "CVE\n1\r2\t3\0" + (char) 0x1B + "[31m" + (char) 0x7F + (char) 0x85
                + (char) 0x2028 + (char) 0x202E + Character.toString(0xE0001) + "è";
        String message = new InvalidIdentifierException(id).getMessage();

        assertThat(message).contains("\"CVE\\u000A1\\u000D2\\u00093\\u0000\\u001B[31m\\u007F\\u0085\\u2028\\u202E\\uE0001è\"");
        assertThat(message.chars()).noneMatch(Character::isISOControl);
        assertThat(message.lines()).hasSize(1);
    }
}
