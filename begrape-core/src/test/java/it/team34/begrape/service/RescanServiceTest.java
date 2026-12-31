package it.team34.begrape.service;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.testkit.FakeScanner;
import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.Severity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RescanServiceTest {

    private static final String A = "pkg:maven/it.team34/app-a@1.0.0";
    private static final String B = "pkg:maven/it.team34/level-b@1.0.0";
    private static final String C = "pkg:maven/it.team34/level-c@1.0.0";
    private static final String D = "pkg:maven/it.team34/level-d@1.0.0";
    private static final String REGISTRANT = "0xregistrant";
    private static final String REPORTER = "0xreporter";

    private final InMemoryRegistryClient registry = new InMemoryRegistryClient()
            .withRole(Role.REGISTRANT, REGISTRANT)
            .withRole(Role.REPORTER, REPORTER)
            .asAccount(REGISTRANT);

    /** Registra la catena a → b → c → d, partendo dalle dipendenze. */
    private void registerChain() {
        registry.register(RegistrationRequest.dependency(D, "Apache-2.0", List.of()));
        registry.register(RegistrationRequest.dependency(C, "Apache-2.0", List.of(D)));
        registry.register(RegistrationRequest.dependency(B, "Apache-2.0", List.of(C)));
        registry.register(RegistrationRequest.dependency(A, "Apache-2.0", List.of(B)));
    }

    @Test
    @Tag("rf-14_01")
    @DisplayName("rf-14_01 la riscansione segnala solo le vulnerabilità nuove dei componenti registrati")
    void rescan() {
        registerChain();
        registry.asAccount(REPORTER);
        new ReportingService(registry).report(C, "CVE-2", Severity.HIGH);
        FakeScanner scanner = new FakeScanner()
                .with(B, "X".repeat(40), Severity.HIGH)
                .with(D, "CVE-1", Severity.CRITICAL)
                .with(C, "CVE-2", Severity.HIGH)
                .with(B, "CVE-3", Severity.NEGLIGIBLE);
        List<String> warnings = new ArrayList<>();
        var summary = new RescanService(registry, scanner, warnings::add).run();
        assertThat(summary.components()).isEqualTo(4);
        assertThat(summary.newReports()).isEqualTo(1);
        assertThat(summary.alreadyPresent()).isEqualTo(1);
        assertThat(summary.ignored()).isEqualTo(1);
        assertThat(summary.errors()).isEqualTo(1);
        assertThat(warnings).singleElement().asString().contains("non riuscita");
        assertThat(registry.isActivelyReported(D, "CVE-1")).isTrue();
        assertThat(scanner.lastSbom().purl()).containsExactlyInAnyOrder(A, B, C, D);
    }

    @Test
    @Tag("rf-14_01")
    @DisplayName("rf-14_01 senza scanner la riscansione si interrompe con causa e azione")
    void rescanWithoutScanner() {
        assertThatThrownBy(() -> new RescanService(registry, new FakeScanner().absent(), s -> { }).run())
                .isInstanceOf(BeGrapeException.class).hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rf-14_01")
    @Tag("rf-08_10")
    @DisplayName("rf-14_01 rf-08_10 la riscansione non riattiva una vulnerabilità ritirata e non emette alert")
    void rescanDoesNotReactivateWithdrawn() {
        registerChain();
        registry.asAccount(REPORTER);
        var reporting = new ReportingService(registry);
        reporting.report(C, "CVE-2", Severity.HIGH);
        reporting.withdraw(C, "CVE-2");
        int alertsBefore = registry.emittedAlerts().size();
        FakeScanner scanner = new FakeScanner().with(C, "CVE-2", Severity.HIGH).with(D, "CVE-1", Severity.CRITICAL);
        var summary = new RescanService(registry, scanner, s -> { }).run();
        assertThat(summary.newReports()).isEqualTo(1);
        assertThat(summary.alreadyPresent()).isEqualTo(1);
        assertThat(summary.errors()).isZero();
        assertThat(registry.isActivelyReported(C, "CVE-2")).isFalse();
        assertThat(registry.reports(C)).singleElement().satisfies(r -> assertThat(r.withdrawn()).isTrue());
        assertThat(registry.isActivelyReported(D, "CVE-1")).isTrue();
        // CVE-1 su D si propaga a D, C, B, A (4 alert); nessun nuovo alert per CVE-2.
        var alerts = registry.emittedAlerts();
        assertThat(alerts.subList(alertsBefore, alerts.size()))
                .hasSize(4)
                .allSatisfy(a -> assertThat(a.vulnerabilityId()).isEqualTo("CVE-1"));
    }
}
