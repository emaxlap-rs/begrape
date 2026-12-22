package it.team34.begrape.types;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DomainModelTest {

    private static final String A = "pkg:maven/x/a@1";
    private static final String B = "pkg:maven/x/b@1";

    @Test
    @Tag("rf-01_04")
    @DisplayName("rf-01_04 SbomDocument conserva l'ordine di inserimento, applica i valori predefiniti ed è immutabile")
    void sbomDocument() {
        Map<String, String> licenses = new LinkedHashMap<>();
        licenses.put(B, "MIT");
        licenses.put(A, "Apache-2.0");
        List<String> edges = new ArrayList<>(List.of(B));
        SbomDocument sbom = new SbomDocument(Optional.of(A), licenses, Map.of(A, edges));
        licenses.clear();
        edges.clear();

        assertThat(sbom.purl()).containsExactly(B, A);
        assertThat(sbom.dependenciesOf(A)).containsExactly(B);
        assertThat(sbom.dependenciesOf(B)).isEmpty();
        assertThat(sbom.licenseOf(B)).isEqualTo("MIT");
        assertThat(sbom.licenseOf("pkg:maven/x/missing@1")).isEqualTo("NOASSERTION");
        assertThatThrownBy(() -> sbom.licenses().put("k", "v")).isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> sbom.dependencies().clear()).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    @DisplayName("Component e RegistrationRequest copiano le proprie dipendenze")
    void defensiveCopies() {
        List<String> dependencies = new ArrayList<>(List.of(B));
        Component component = new Component(A, "MIT", "0x1", Instant.EPOCH, Optional.empty(), Optional.empty(), dependencies);
        RegistrationRequest request = RegistrationRequest.dependency(A, "MIT", dependencies);
        dependencies.clear();

        assertThat(component.dependencies()).containsExactly(B);
        assertThat(request.dependencies()).containsExactly(B);
        assertThat(request.sbomHash()).isEmpty();
        assertThat(request.sbomRef()).isEmpty();
    }

    @Test
    @Tag("rf-10_01")
    @DisplayName("rf-10_01 una segnalazione ritirata non è più attiva")
    void activeReport() {
        assertThat(report(false).isActive()).isTrue();
        assertThat(report(true).isActive()).isFalse();
    }

    @Test
    @Tag("rf-02_01")
    @DisplayName("rf-02_01 stato di sicurezza: non registrato e registrato con segnalazioni")
    void securityStatus() {
        SecurityStatus missing = SecurityStatus.notRegistered(A);
        assertThat(missing.isRegistered()).isFalse();
        assertThat(missing.effectiveSeverity()).isEmpty();
        assertThat(missing.entries()).isEmpty();

        List<String> path = new ArrayList<>(List.of(A, B));
        var entry = new SecurityStatus.Entry(report(false), B, path);
        List<SecurityStatus.Entry> entries = new ArrayList<>(List.of(entry));
        SecurityStatus affected = new SecurityStatus(A, SecurityStatus.Status.AFFECTED, Optional.of(Severity.HIGH), entries);
        path.clear();
        entries.clear();
        assertThat(affected.isRegistered()).isTrue();
        assertThat(affected.entries()).containsExactly(entry);
        assertThat(entry.path()).containsExactly(A, B);
    }

    @Test
    @DisplayName("I ruoli espongono i nomi delle costanti del contratto")
    void roles() {
        assertThat(Role.REGISTRANT.contractName()).isEqualTo("REGISTRANT_ROLE");
        assertThat(Role.REPORTER.contractName()).isEqualTo("REPORTER_ROLE");
    }

    private static VulnerabilityReport report(boolean withdrawn) {
        return new VulnerabilityReport("CVE-2021-44228", Severity.HIGH, "0x2", Instant.EPOCH, withdrawn,
                withdrawn ? Optional.of(Instant.EPOCH) : Optional.empty());
    }
}
