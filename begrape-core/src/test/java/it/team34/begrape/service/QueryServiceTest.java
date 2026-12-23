package it.team34.begrape.service;

import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.SecurityStatus;
import it.team34.begrape.types.SecurityStatus.Status;
import it.team34.begrape.types.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class QueryServiceTest {
    private static final String A = "pkg:maven/it.team34/app-a@1.0.0";
    private static final String B = "pkg:maven/it.team34/level-b@1.0.0";
    private static final String C = "pkg:maven/it.team34/level-c@1.0.0";
    private static final String D = "pkg:maven/it.team34/level-d@1.0.0";
    private static final String REGISTRANT = "0xregistrant";
    private static final String REPORTER = "0xreporter";

    private final InMemoryRegistryClient registry = registeredChain();
    private final QueryService service = new QueryService(registry);

    /**
     * Costruisce la catena A -> B -> C -> D direttamente nel registro in memoria,
     * senza dipendere dal servizio di registrazione della issue #21.
     */
    private static InMemoryRegistryClient registeredChain() {
        InMemoryRegistryClient registry = new InMemoryRegistryClient()
                .withRole(Role.REGISTRANT, REGISTRANT)
                .withRole(Role.REPORTER, REPORTER)
                .asAccount(REGISTRANT);
        // Le dipendenze vanno registrate prima dei componenti dipendenti.
        registry.register(RegistrationRequest.dependency(D, "Apache-2.0", List.of()));
        registry.register(RegistrationRequest.dependency(C, "Apache-2.0", List.of(D)));
        registry.register(RegistrationRequest.dependency(B, "Apache-2.0", List.of(C)));
        registry.register(RegistrationRequest.dependency(A, "Apache-2.0", List.of(B)));
        return registry;
    }

    private void report(String purl, String id, Severity severity) {
        registry.asAccount(REPORTER);
        new ReportingService(registry).report(purl, id, severity);
    }

    @Test
    @Tag("rf-07_01")
    @Tag("rf-06_01")
    @DisplayName("rf-07_01 rf-06_01 registration data from purl")
    void registrationData() {
        var a = service.component(A).orElseThrow();
        assertThat(a.purl()).isEqualTo(A);
        assertThat(a.registrant()).isEqualTo(REGISTRANT);
        assertThat(a.license()).isEqualTo("Apache-2.0");
        assertThat(a.registeredAt()).isNotNull();
        assertThat(a.dependencies()).containsExactly(B);
    }

    @Test
    @Tag("rf-07_02")
    @Tag("rf-07_04")
    @DisplayName("rf-07_02 rf-07_04 direct dependencies and dependents")
    void directLinks() {
        assertThat(service.directDependencies(B)).containsExactly(C);
        assertThat(service.directDependents(B)).containsExactly(A);
    }

    @Test
    @Tag("rf-07_03")
    @Tag("rf-07_05")
    @DisplayName("rf-07_03 rf-07_05 transitive closures: all and only, once each, excluding root")
    void transitiveClosures() {
        // diamante: E dipende da B e da C' che dipende a sua volta da D
        String e = "pkg:maven/x/e@1.0.0";
        String c2 = "pkg:maven/x/c2@1.0.0";
        registry.asAccount(REGISTRANT);
        registry.register(RegistrationRequest.dependency(c2, "", List.of(D)));
        registry.register(RegistrationRequest.dependency(e, "", List.of(B, c2)));
        assertThat(service.transitiveDependencies(e)).containsExactlyInAnyOrder(B, C, D, c2);
        assertThat(service.transitiveDependents(D)).containsExactlyInAnyOrder(C, B, A, c2, e);
        assertThat(service.transitiveDependencies(D)).isEmpty();
    }

    @Test
    @Tag("rf-07_06")
    @DisplayName("rf-07_06 unregistered component")
    void notRegistered() {
        SecurityStatus s = service.securityStatus("pkg:maven/x/unknown@1.0.0");
        assertThat(s.status()).isEqualTo(Status.NOT_REGISTERED);
        assertThat(s.isRegistered()).isFalse();
        assertThat(service.component("pkg:maven/x/unknown@1.0.0")).isEmpty();
    }

    @Test
    @Tag("rf-07_07")
    @DisplayName("rf-07_07 reads require no credentials and do not write")
    void readsWithoutCredentials() {
        int before = registry.transactions();
        registry.asAccount(null);
        service.securityStatus(A);
        service.transitiveDependencies(A);
        service.transitiveDependents(D);
        assertThat(registry.transactions()).isEqualTo(before);
    }

    @Test
    @Tag("rf-02_01")
    @DisplayName("rf-02_01 registered component without reports: clean")
    void clean() {
        SecurityStatus s = service.securityStatus(A);
        assertThat(s.status()).isEqualTo(Status.CLEAN);
        assertThat(s.effectiveSeverity()).isEmpty();
    }

    @Test
    @Tag("rf-08_02")
    @Tag("rf-08_03")
    @Tag("rf-10_01")
    @DisplayName("rf-08_02 rf-08_03 rf-10_01 reported vulnerable, dependents affected with origin and path")
    void vulnerableAndAffected() {
        report(D, "CVE-2026-0001", Severity.HIGH);
        SecurityStatus d = service.securityStatus(D);
        assertThat(d.status()).isEqualTo(Status.VULNERABLE);
        SecurityStatus a = service.securityStatus(A);
        assertThat(a.status()).isEqualTo(Status.AFFECTED);
        assertThat(a.effectiveSeverity()).contains(Severity.HIGH);
        var entry = a.entries().get(0);
        assertThat(entry.origin()).isEqualTo(D);
        assertThat(entry.path()).containsExactly(A, B, C, D);
        assertThat(entry.report().reporter()).isEqualTo(REPORTER);
        assertThat(entry.report().vulnerabilityId()).isEqualTo("CVE-2026-0001");
        assertThat(entry.report().reportedAt()).isNotNull();
    }

    @Test
    @Tag("rf-08_09")
    @DisplayName("rf-08_09 component registered after report is affected")
    void registeredAfter() {
        report(D, "CVE-2026-0001", Severity.MEDIUM);
        registry.asAccount(REGISTRANT);
        String added = "pkg:maven/x/added@1.0.0";
        registry.register(RegistrationRequest.dependency(added, "", List.of(A)));
        assertThat(service.securityStatus(added).status()).isEqualTo(Status.AFFECTED);
    }

    @Test
    @Tag("rf-08_10")
    @Tag("rf-10_01")
    @DisplayName("rf-08_10 rf-10_01 withdrawn report remains visible but does not count")
    void withdrawn() {
        report(D, "CVE-2026-0001", Severity.CRITICAL);
        report(C, "CVE-2026-0002", Severity.LOW);
        registry.asAccount(REPORTER);
        new ReportingService(registry).withdraw(D, "cve-2026-0001");
        SecurityStatus a = service.securityStatus(A);
        assertThat(a.status()).isEqualTo(Status.AFFECTED);
        assertThat(a.effectiveSeverity()).contains(Severity.LOW);
        assertThat(a.entries()).hasSize(2)
                .anyMatch(e -> e.report().withdrawn() && e.report().withdrawnAt().isPresent());
        assertThat(service.securityStatus(D).status()).isEqualTo(Status.CLEAN);
    }

    @Test
    @DisplayName("Security status of multiple components in one call, reading reports once")
    void multipleComponents() {
        report(C, "CVE-2026-0003", Severity.MEDIUM);
        var statuses = service.securityStatus(List.of(A, B, C, D, "pkg:maven/x/unknown@1"));
        assertThat(statuses.get(A).status()).isEqualTo(Status.AFFECTED);
        assertThat(statuses.get(C).status()).isEqualTo(Status.VULNERABLE);
        assertThat(statuses.get(D).status()).isEqualTo(Status.CLEAN);
        assertThat(statuses.get("pkg:maven/x/unknown@1").status()).isEqualTo(Status.NOT_REGISTERED);
    }
}
