package it.team34.begrape.service;

import it.team34.begrape.types.Alert;
import it.team34.begrape.types.Severity;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.RegistrationRequest;

import it.team34.begrape.errors.UnauthorizedAccountException;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.ComponentNotRegisteredException;
import it.team34.begrape.errors.MissingCredentialsException;
import it.team34.begrape.errors.InvalidIdentifierException;
import it.team34.begrape.errors.ReportNotActiveException;
import it.team34.begrape.errors.VulnerabilityAlreadyReportedException;

import it.team34.begrape.testkit.InMemoryRegistryClient;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ReportingServiceTest {

    private static final String A = "pkg:maven/it.team34/app-a@1.0.0";
    private static final String B = "pkg:maven/it.team34/level-b@1.0.0";
    private static final String C = "pkg:maven/it.team34/level-c@1.0.0";
    private static final String D = "pkg:maven/it.team34/level-d@1.0.0";

    private static final String REGISTRANT = "0xregistrant";
    private static final String REPORTER = "0xreporter";
    private static final String OTHER_REPORTER = "0xreporter2";

    private final InMemoryRegistryClient registry = registeredChain();

    private final ReportingService service = new ReportingService(registry);

    /**
     * Costruisce una catena di dipendenze A -> B -> C -> D
     * direttamente nel registro in memoria, senza dipendere
     * dal servizio di registrazione della issue #21.
     */
    private static InMemoryRegistryClient registeredChain() {

        InMemoryRegistryClient registry = new InMemoryRegistryClient()
                .withRole(Role.REGISTRANT, REGISTRANT)
                .withRole(Role.REPORTER, REPORTER)
                .withRole(Role.REPORTER, OTHER_REPORTER)
                .asAccount(REGISTRANT);

        // Le dipendenze vengono registrate prima dei componenti dipendenti.
        registry.register(RegistrationRequest.dependency(
                D, "Apache-2.0", List.of()));

        registry.register(RegistrationRequest.dependency(
                C, "Apache-2.0", List.of(D)));

        registry.register(RegistrationRequest.dependency(
                B, "Apache-2.0", List.of(C)));

        registry.register(RegistrationRequest.dependency(
                A, "Apache-2.0", List.of(B)));

        return registry.asAccount(REPORTER);
    }

    @Test
    @Tag("rf-08_01")
    @DisplayName("Il segnalatore registra identificativo e gravità; l'identificativo viene normalizzato")
    void report() {

        service.report(D, "  cve-2021-44228 ", Severity.CRITICAL);

        assertThat(registry.reports(D))
                .singleElement()
                .satisfies(report -> {
                    assertThat(report.vulnerabilityId())
                            .isEqualTo("CVE-2021-44228");

                    assertThat(report.severity())
                            .isEqualTo(Severity.CRITICAL);
                });

        assertThat(service.isActivelyReported(D, "CVE-2021-44228"))
                .isTrue();
    }

    @Test
    @Tag("rf-08_01")
    @DisplayName("Le gravità negligible e unknown non possono essere segnalate")
    void nonReportableSeverity() {

        assertThatThrownBy(() ->
                service.report(D, "CVE-1", Severity.NEGLIGIBLE))
                .isInstanceOf(BeGrapeException.class)
                .hasMessageContaining("Azione:");

        assertThatThrownBy(() ->
                service.report(D, "CVE-1", Severity.UNKNOWN))
                .isInstanceOf(BeGrapeException.class)
                .hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rf-08_01")
    @DisplayName("Un identificativo vuoto, troppo lungo o non ASCII viene rifiutato")
    void invalidIdentifier() {

        assertThatThrownBy(() ->
                service.report(D, " ", Severity.HIGH))
                .isInstanceOf(InvalidIdentifierException.class);

        assertThatThrownBy(() ->
                service.report(D, "X".repeat(33), Severity.HIGH))
                .isInstanceOf(InvalidIdentifierException.class);

        assertThatThrownBy(() ->
                service.report(D, "CVE-è", Severity.HIGH))
                .isInstanceOf(InvalidIdentifierException.class);

        assertThatThrownBy(() ->
                ReportingService.normalizeId(null))
                .isInstanceOf(InvalidIdentifierException.class);

        assertThat(ReportingService.normalizeId("x".repeat(32)))
                .isEqualTo("x".repeat(32));
    }

    @Test
    @Tag("rf-08_01")
    @DisplayName("I caratteri non ammessi vengono rifiutati prima della normalizzazione, senza transazioni")
    void forbiddenCharactersInIdentifier() {

        int transactions = registry.transactions();

        List<String> invalidIds = List.of(
                // Caratteri non ASCII che toUpperCase() convertirebbe in ASCII.
                "CVE-\u00DF",
                "cve-\u0131",
                // Caratteri di controllo interni.
                "CVE-1\0X",
                "CVE\n1",
                "CVE-1\u007F",
                // Caratteri di controllo esterni, che trim() eliminerebbe.
                "CVE-1\0",
                "\0CVE-1",
                "\tCVE-1",
                "CVE-1\n",
                // Spazio interno.
                "CVE 1");

        assertThat(invalidIds).allSatisfy(id ->
                assertThatThrownBy(() ->
                        service.report(D, id, Severity.HIGH))
                        .isInstanceOf(InvalidIdentifierException.class));

        assertThat(registry.transactions())
                .isEqualTo(transactions);
    }

    @Test
    @Tag("rf-08_01")
    @DisplayName("Gli spazi iniziali e finali non contano nel limite di 32 caratteri")
    void surroundingSpacesInIdentifier() {

        assertThat(ReportingService.normalizeId("  " + "x".repeat(32) + "  "))
                .isEqualTo("x".repeat(32));

        assertThatThrownBy(() ->
                ReportingService.normalizeId(" " + "x".repeat(33) + " "))
                .isInstanceOf(InvalidIdentifierException.class);
    }

    @Test
    @Tag("rf-08_01")
    @DisplayName("Gli identificativi CVE vengono convertiti interamente in maiuscolo")
    void canonicalCveIdentifier() {

        assertThat(List.of("cve-2021-44228", "Cve-2021-44228", " CVE-2021-44228 "))
                .allSatisfy(id ->
                        assertThat(ReportingService.normalizeId(id))
                                .isEqualTo("CVE-2021-44228"));
    }

    @Test
    @Tag("rf-08_01")
    @DisplayName("Gli identificativi GHSA hanno prefisso maiuscolo e suffisso minuscolo")
    void canonicalGhsaIdentifier() {

        assertThat(List.of(
                "GHSA-jfh8-c2jp-5v3q",
                "ghsa-jfh8-c2jp-5v3q",
                "GHSA-JFH8-C2JP-5V3Q",
                " gHsA-JfH8-c2Jp-5V3q "))
                .allSatisfy(id ->
                        assertThat(ReportingService.normalizeId(id))
                                .isEqualTo("GHSA-jfh8-c2jp-5v3q"));
    }

    @Test
    @Tag("rf-08_01")
    @DisplayName("Gli identificativi di altre famiglie conservano maiuscole e minuscole")
    void otherIdentifiersPreserveCase() {

        assertThat(List.of(
                "PYSEC-2021-19",
                "Snyk-Java-Log4j-1",
                "osv-2020-111",
                // Il prefisso conta soltanto se completo di trattino e iniziale.
                "cveX-1",
                "ghsaX-1",
                "x-CVE-1a"))
                .allSatisfy(id ->
                        assertThat(ReportingService.normalizeId(" " + id + " "))
                                .isEqualTo(id));
    }

    @Test
    @Tag("rf-08_07")
    @DisplayName("Una segnalazione GHSA duplicata viene riconosciuta con qualsiasi combinazione di maiuscole e minuscole")
    void duplicateGhsaReport() {

        service.report(D, "ghsa-JFH8-c2jp-5V3Q", Severity.HIGH);

        assertThat(registry.reports(D))
                .singleElement()
                .satisfies(report ->
                        assertThat(report.vulnerabilityId())
                                .isEqualTo("GHSA-jfh8-c2jp-5v3q"));

        int alerts = registry.emittedAlerts().size();
        int transactions = registry.transactions();

        assertThat(List.of(
                "GHSA-jfh8-c2jp-5v3q",
                "ghsa-jfh8-c2jp-5v3q",
                "GHSA-JFH8-C2JP-5V3Q"))
                .allSatisfy(id ->
                        assertThatThrownBy(() ->
                                service.report(D, id, Severity.HIGH))
                                .isInstanceOf(VulnerabilityAlreadyReportedException.class));

        assertThat(registry.emittedAlerts())
                .hasSize(alerts);

        assertThat(registry.transactions())
                .isEqualTo(transactions);
    }

    @Test
    @Tag("rf-08_10")
    @DisplayName("Una segnalazione GHSA può essere verificata e ritirata con qualsiasi combinazione di maiuscole e minuscole")
    void ghsaVerificationAndWithdrawal() {

        service.report(D, "GHSA-jfh8-c2jp-5v3q", Severity.HIGH);

        // Il registro conserva la forma canonica, non quella in maiuscolo.
        assertThat(registry.isActivelyReported(D, "GHSA-jfh8-c2jp-5v3q"))
                .isTrue();

        assertThat(service.isActivelyReported(D, "ghsa-JFH8-C2JP-5V3Q"))
                .isTrue();

        service.withdraw(D, "GHSA-JFH8-C2JP-5V3Q");

        assertThat(service.isActivelyReported(D, "GHSA-jfh8-c2jp-5v3q"))
                .isFalse();
    }

    @Test
    @Tag("rf-08_10")
    @DisplayName("hasReport restituisce true anche per una segnalazione ritirata, normalizzando PURL e id")
    void hasReportIncludesWithdrawn() {
        assertThat(service.hasReport(D, "CVE-1")).isFalse();
        service.report(D, "CVE-1", Severity.HIGH);
        assertThat(service.hasReport(" " + D + " ", " cve-1 ")).isTrue();
        service.withdraw(D, "CVE-1");
        assertThat(service.isActivelyReported(D, "CVE-1")).isFalse();
        assertThat(service.hasReport(" " + D + " ", " cve-1 ")).isTrue();
    }

    @Test
    @Tag("rf-08_01")
    @DisplayName("La segnalazione su un componente non registrato viene rifiutata")
    void unregisteredComponent() {

        assertThatThrownBy(() ->
                service.report(
                        "pkg:maven/x/missing@1",
                        "CVE-1",
                        Severity.HIGH))
                .isInstanceOf(ComponentNotRegisteredException.class);
    }

    @Test
    @Tag("rf-08_07")
    @DisplayName("Una segnalazione duplicata non genera ulteriori alert o transazioni riuscite")
    void duplicateReport() {

        service.report(D, "CVE-1", Severity.HIGH);

        int alerts = registry.emittedAlerts().size();
        int transactions = registry.transactions();

        assertThatThrownBy(() ->
                service.report(D, "cve-1", Severity.HIGH))
                .isInstanceOf(VulnerabilityAlreadyReportedException.class);

        assertThat(registry.emittedAlerts())
                .hasSize(alerts);

        assertThat(registry.transactions())
                .isEqualTo(transactions);
    }

    @Test
    @Tag("rf-08_04")
    @Tag("rf-08_05")
    @DisplayName("Viene generato un alert per ogni componente interessato dalla vulnerabilità")
    void alertPropagation() {

        service.report(D, "CVE-1", Severity.HIGH);

        assertThat(registry.emittedAlerts())
                .extracting(Alert::affected)
                .containsExactly(D, C, B, A);

        assertThat(registry.emittedAlerts())
                .allSatisfy(alert -> {

                    assertThat(alert.origin())
                            .isEqualTo(D);

                    assertThat(alert.vulnerabilityId())
                            .isEqualTo("CVE-1");

                    assertThat(alert.severity())
                            .isEqualTo(Severity.HIGH);
                });
    }

    @Test
    @Tag("rf-09_01")
    @Tag("rf-09_02")
    @DisplayName("La sottoscrizione normalizza i PURL e consegna soltanto gli alert richiesti")
    void subscription() {

        List<Alert> received = new ArrayList<>();

        try (var subscription =
                     service.subscribe(Set.of("  " + A, C + " "), received::add)) {

            service.report(D, "CVE-1", Severity.MEDIUM);
        }

        assertThat(received)
                .extracting(Alert::affected)
                .containsExactly(C, A);

        // Dopo la chiusura della sottoscrizione non arrivano nuovi alert.
        service.report(D, "CVE-2", Severity.MEDIUM);

        assertThat(received).hasSize(2);
    }

    @Test
    @Tag("rf-09_01")
    @DisplayName("Una sottoscrizione senza PURL viene rifiutata")
    void emptySubscription() {

        assertThatThrownBy(() ->
                service.subscribe(Set.of(), alert -> { }))
                .isInstanceOf(BeGrapeException.class)
                .hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rf-08_10")
    @DisplayName("Soltanto il segnalatore originale può ritirare una segnalazione")
    void withdrawal() {

        service.report(D, "CVE-1", Severity.HIGH);

        registry.asAccount(OTHER_REPORTER);

        assertThatThrownBy(() ->
                service.withdraw(D, "CVE-1"))
                .isInstanceOf(UnauthorizedAccountException.class);

        registry.asAccount(REPORTER);

        service.withdraw(D, "CVE-1");

        assertThat(service.isActivelyReported(D, "CVE-1"))
                .isFalse();

        assertThatThrownBy(() ->
                service.withdraw(D, "CVE-1"))
                .isInstanceOf(ReportNotActiveException.class);

        // Una vulnerabilità ritirata può essere segnalata nuovamente.
        registry.asAccount(OTHER_REPORTER);

        service.report(D, "CVE-1", Severity.LOW);

        assertThat(registry.reports(D))
                .satisfiesExactly(
                        old -> {
                            assertThat(old.reporter()).isEqualTo(REPORTER);
                            assertThat(old.withdrawnAt()).isPresent();
                        },
                        active -> {
                            assertThat(active.reporter()).isEqualTo(OTHER_REPORTER);
                            assertThat(active.isActive()).isTrue();
                        });

        assertThat(service.isActivelyReported(D, "CVE-1")).isTrue();
    }

    @Test
    @Tag("rf-12_02")
    @DisplayName("La segnalazione senza ruolo o senza credenziali viene rifiutata")
    void missingRoleOrCredentials() {

        registry.asAccount(REGISTRANT);

        assertThatThrownBy(() ->
                service.report(D, "CVE-1", Severity.HIGH))
                .isInstanceOf(UnauthorizedAccountException.class)
                .hasMessageContaining("REPORTER_ROLE");

        registry.asAccount(null);

        assertThatThrownBy(() ->
                service.report(D, "CVE-1", Severity.HIGH))
                .isInstanceOf(MissingCredentialsException.class);
    }

    @Test
    @Tag("rf-08_01")
    @DisplayName("I PURL e gli identificativi vengono normalizzati durante segnalazione, verifica e ritiro")
    void canonicalPurl() {

        service.report("  " + D + "  ", " cve-1 ", Severity.HIGH);

        assertThat(service.isActivelyReported(D, "CVE-1"))
                .isTrue();

        assertThat(service.isActivelyReported(" " + D, "cve-1"))
                .isTrue();

        service.withdraw(" " + D + " ", " cve-1 ");

        assertThat(service.isActivelyReported(D, "CVE-1"))
                .isFalse();
    }

    @Test
    @Tag("rf-08_01")
    @Tag("rf-09_01")
    @Tag("rnf-13")
    @DisplayName("I PURL con qualificatori in ordine differente indicano lo stesso componente")
    void purlQualifiersOrder() {

        String canonical = "pkg:maven/it.team34/qualified@1.0.0?classifier=sources&type=jar";
        String reordered = "pkg:maven/it.team34/qualified@1.0.0?type=jar&classifier=sources";

        registry.asAccount(REGISTRANT).register(RegistrationRequest.dependency(
                canonical, "Apache-2.0", List.of()));
        registry.asAccount(REPORTER);

        List<Alert> received = new ArrayList<>();

        try (var subscription =
                     service.subscribe(Set.of(reordered), received::add)) {

            service.report(reordered, "CVE-1", Severity.HIGH);
        }

        assertThat(received)
                .singleElement()
                .satisfies(alert ->
                        assertThat(alert.affected()).isEqualTo(canonical));

        assertThat(service.isActivelyReported(canonical, "CVE-1"))
                .isTrue();

        assertThat(service.isActivelyReported(reordered, "CVE-1"))
                .isTrue();

        service.withdraw(reordered, "CVE-1");

        assertThat(service.isActivelyReported(canonical, "CVE-1"))
                .isFalse();
    }

    @Test
    @Tag("rf-08_07")
    @DisplayName("Il controllo preventivo impedisce di inviare una segnalazione già attiva al registro")
    void duplicateDoesNotInvokeReport() {

        InMemoryRegistryClient testRegistry = new InMemoryRegistryClient() {

            @Override
            public boolean isActivelyReported(
                    String purl, String vulnerabilityId) {

                return true;
            }

            @Override
            public void report(
                    String purl,
                    String vulnerabilityId,
                    Severity severity) {

                throw new AssertionError(
                        "Il metodo report non doveva essere invocato");
            }
        };

        ReportingService testService = new ReportingService(testRegistry);

        assertThatThrownBy(() ->
                testService.report(D, "CVE-1", Severity.HIGH))
                .isInstanceOf(VulnerabilityAlreadyReportedException.class);
    }
}
