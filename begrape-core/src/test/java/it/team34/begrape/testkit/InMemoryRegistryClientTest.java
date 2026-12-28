package it.team34.begrape.testkit;

import it.team34.begrape.types.Alert;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.Severity;
import it.team34.begrape.errors.ArchiveUnreachableException;
import it.team34.begrape.errors.ComponentAlreadyRegisteredException;
import it.team34.begrape.errors.DependencyNotRegisteredException;
import it.team34.begrape.errors.MissingCredentialsException;
import it.team34.begrape.errors.ReportNotActiveException;
import it.team34.begrape.errors.UnauthorizedAccountException;
import it.team34.begrape.errors.VulnerabilityAlreadyReportedException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Il fake deve rifiutare gli stessi input di BeGrapeLedger (rnf-17), altrimenti i test dei servizi passerebbero per il motivo sbagliato. */
@Tag("rnf-17")
class InMemoryRegistryClientTest {

    private static final String REGISTRANT = "0xregistrant";
    private static final String REPORTER = "0xreporter";
    private static final String OTHER_REPORTER = "0xother";

    private final InMemoryRegistryClient registry = new InMemoryRegistryClient()
            .withRole(Role.REGISTRANT, REGISTRANT)
            .withRole(Role.REPORTER, REPORTER)
            .withRole(Role.REPORTER, OTHER_REPORTER);

    private static RegistrationRequest req(String purl, String... deps) {
        return RegistrationRequest.dependency(purl, "MIT", List.of(deps));
    }

    @Test
    @DisplayName("rf-06_02 un purl già registrato viene rifiutato")
    void registerRejectsExistingPurl() {
        registry.asAccount(REGISTRANT).register(req("pkg:maven/x/a@1"));
        assertThatThrownBy(() -> registry.register(req("pkg:maven/x/a@1")))
                .isInstanceOf(ComponentAlreadyRegisteredException.class);
    }

    @Test
    @DisplayName("rf-06_03 una dipendenza mancante annulla l'intero lotto")
    void missingDependencyRevertsBatch() {
        registry.asAccount(REGISTRANT);
        assertThatThrownBy(() -> registry.registerBatch(List.of(req("pkg:maven/x/a@1"), req("pkg:maven/x/b@1", "pkg:maven/x/z@1"))))
                .isInstanceOf(DependencyNotRegisteredException.class);
        assertThat(registry.componentCount()).isZero();
    }

    @Test
    @DisplayName("rf-06_07 il lotto salta i componenti già registrati")
    void batchSkipsExisting() {
        registry.asAccount(REGISTRANT).register(req("pkg:maven/x/a@1"));
        int added = registry.registerBatch(List.of(req("pkg:maven/x/a@1"), req("pkg:maven/x/b@1", "pkg:maven/x/a@1")));
        assertThat(added).isEqualTo(1);
        assertThat(registry.componentCount()).isEqualTo(2);
    }

    @Test
    @DisplayName("rf-08_05 diamante: esattamente un alert per nodo")
    void diamondEmitsOneAlertPerNode() {
        registry.asAccount(REGISTRANT).registerBatch(List.of(req("pkg:maven/x/d@1"), req("pkg:maven/x/b@1", "pkg:maven/x/d@1"),
                req("pkg:maven/x/c@1", "pkg:maven/x/d@1"), req("pkg:maven/x/a@1", "pkg:maven/x/b@1", "pkg:maven/x/c@1")));
        registry.asAccount(REPORTER).report("pkg:maven/x/d@1", "CVE-2021-44228", Severity.CRITICAL);
        assertThat(registry.emittedAlerts()).extracting(Alert::affected)
                .containsExactlyInAnyOrder("pkg:maven/x/d@1", "pkg:maven/x/b@1", "pkg:maven/x/c@1", "pkg:maven/x/a@1");
    }

    @Test
    @DisplayName("rf-08_07 una segnalazione attiva non può essere ripetuta")
    void duplicateReportRejected() {
        registry.asAccount(REGISTRANT).register(req("pkg:maven/x/a@1"));
        registry.asAccount(REPORTER).report("pkg:maven/x/a@1", "CVE-1", Severity.HIGH);
        assertThatThrownBy(() -> registry.report("pkg:maven/x/a@1", "CVE-1", Severity.HIGH))
                .isInstanceOf(VulnerabilityAlreadyReportedException.class);
    }

    @Test
    @DisplayName("rf-08_10 solo il segnalatore originale può ritirare")
    void onlyOriginalReporterWithdraws() {
        registry.asAccount(REGISTRANT).register(req("pkg:maven/x/a@1"));
        registry.asAccount(REPORTER).report("pkg:maven/x/a@1", "CVE-1", Severity.HIGH);
        assertThatThrownBy(() -> registry.asAccount(OTHER_REPORTER).withdraw("pkg:maven/x/a@1", "CVE-1"))
                .isInstanceOf(UnauthorizedAccountException.class);
    }

    @Test
    @Tag("rf-08_10")
    @DisplayName("rf-08_10 un altro segnalatore non è autorizzato nemmeno su una segnalazione già ritirata")
    void otherReporterRejectedOnWithdrawnReport() {
        String purl = "pkg:maven/x/a@1";
        registry.asAccount(REGISTRANT).register(req(purl));
        registry.asAccount(REPORTER).report(purl, "CVE-1", Severity.HIGH);
        registry.withdraw(purl, "CVE-1");
        var history = registry.reports(purl);
        int transactions = registry.transactions();

        assertThatThrownBy(() -> registry.asAccount(OTHER_REPORTER).withdraw(purl, "CVE-1"))
                .isInstanceOf(UnauthorizedAccountException.class).hasMessageContaining("segnalatore originale");
        assertThatThrownBy(() -> registry.asAccount(REPORTER).withdraw(purl, "CVE-1"))
                .isInstanceOf(ReportNotActiveException.class);
        assertThatThrownBy(() -> registry.asAccount(OTHER_REPORTER).withdraw(purl, "CVE-2"))
                .isInstanceOf(ReportNotActiveException.class);
        assertThatThrownBy(() -> registry.asAccount(REGISTRANT).withdraw(purl, "CVE-1"))
                .isInstanceOf(UnauthorizedAccountException.class).hasMessageContaining("REPORTER_ROLE");
        assertThatThrownBy(() -> registry.asAccount(null).withdraw(purl, "CVE-1"))
                .isInstanceOf(MissingCredentialsException.class);

        assertThat(registry.reports(purl)).isEqualTo(history);
        assertThat(registry.transactions()).isEqualTo(transactions);
    }

    @Test
    @DisplayName("rf-04_05 senza credenziali non viene inviata alcuna transazione")
    void readOnlyWithoutCredentials() {
        registry.asAccount(null);
        assertThatThrownBy(() -> registry.register(req("pkg:maven/x/a@1")))
                .isInstanceOf(MissingCredentialsException.class);
        assertThat(registry.transactions()).isZero();
    }

    @Test
    @Tag("rf-11_01")
    @DisplayName("rf-11_01 l'archivio restituisce i byte salvati; tamper ne altera uno")
    void archiveStoresAndTampers() {
        InMemoryArchive archive = new InMemoryArchive();
        byte[] sbom = "{}".getBytes(StandardCharsets.UTF_8);
        String ref = archive.store(sbom);
        assertThat(ref).isEqualTo("memory://44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a");
        assertThat(archive.retrieve(ref)).isEqualTo(sbom);
        archive.tamper(ref);
        assertThat(archive.retrieve(ref)).isNotEqualTo(sbom);
        archive.makeUnreachable();
        assertThatThrownBy(() -> archive.retrieve(ref)).isInstanceOf(ArchiveUnreachableException.class);
    }
}
