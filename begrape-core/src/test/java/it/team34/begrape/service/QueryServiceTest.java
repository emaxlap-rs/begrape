package it.team34.begrape.service;

import it.team34.begrape.errors.InvalidPurlException;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.SecurityStatus;
import it.team34.begrape.types.SecurityStatus.Status;
import it.team34.begrape.types.Severity;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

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

    /** Vista del registro che conta in {@code readings} le letture delle segnalazioni di ogni purl. */
    private RegistryClient countingReports(Map<String, Integer> readings) {
        return (RegistryClient) Proxy.newProxyInstance(RegistryClient.class.getClassLoader(),
                new Class<?>[]{RegistryClient.class}, (proxy, method, args) -> {
                    if (method.getName().equals("reports")) {
                        readings.merge((String) args[0], 1, Integer::sum);
                    }
                    try {
                        return method.invoke(registry, args);
                    } catch (InvocationTargetException e) {
                        throw e.getCause();
                    }
                });
    }

    @Test
    @Tag("rf-07_01")
    @Tag("rf-06_01")
    @DisplayName("rf-07_01 rf-06_01 dati di registrazione dal purl")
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
    @DisplayName("rf-07_02 rf-07_04 dipendenze e dipendenti diretti")
    void directLinks() {
        assertThat(service.directDependencies(B)).containsExactly(C);
        assertThat(service.directDependents(B)).containsExactly(A);
    }

    @Test
    @Tag("rf-07_03")
    @Tag("rf-07_05")
    @DisplayName("rf-07_03 rf-07_05 chiusure transitive: tutte e sole, una volta, radice esclusa")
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
    @DisplayName("rf-07_06 componente non registrato")
    void notRegistered() {
        SecurityStatus s = service.securityStatus("pkg:maven/x/unknown@1.0.0");
        assertThat(s.status()).isEqualTo(Status.NOT_REGISTERED);
        assertThat(s.isRegistered()).isFalse();
        assertThat(service.component("pkg:maven/x/unknown@1.0.0")).isEmpty();
    }

    @Test
    @Tag("rf-07_07")
    @DisplayName("rf-07_07 le letture non richiedono credenziali e non scrivono")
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
    @DisplayName("rf-02_01 componente registrato senza segnalazioni: integro")
    void clean() {
        SecurityStatus s = service.securityStatus(A);
        assertThat(s.status()).isEqualTo(Status.CLEAN);
        assertThat(s.effectiveSeverity()).isEmpty();
    }

    @Test
    @Tag("rf-08_02")
    @Tag("rf-08_03")
    @Tag("rf-10_01")
    @DisplayName("rf-08_02 rf-08_03 rf-10_01 segnalato vulnerabile, dipendenti colpiti con origine e percorso")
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
    @DisplayName("rf-08_09 un componente registrato dopo la segnalazione risulta colpito")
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
    @DisplayName("rf-08_10 rf-10_01 una segnalazione ritirata resta visibile ma non conta")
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
    @DisplayName("Stato di più componenti in una chiamata, con lettura unica delle segnalazioni")
    void multipleComponents() {
        report(C, "CVE-2026-0003", Severity.MEDIUM);
        Map<String, Integer> readings = new HashMap<>();
        var statuses = new QueryService(countingReports(readings))
                .securityStatus(List.of(A, B, C, D, "pkg:maven/x/unknown@1"));
        assertThat(statuses).containsOnlyKeys(A, B, C, D, "pkg:maven/x/unknown@1");
        assertThat(statuses.get(A).status()).isEqualTo(Status.AFFECTED);
        assertThat(statuses.get(B).status()).isEqualTo(Status.AFFECTED);
        assertThat(statuses.get(C).status()).isEqualTo(Status.VULNERABLE);
        assertThat(statuses.get(D).status()).isEqualTo(Status.CLEAN);
        assertThat(statuses.get("pkg:maven/x/unknown@1").status()).isEqualTo(Status.NOT_REGISTERED);
        // Le chiusure si sovrappongono (D appartiene a tutte), ma ogni nodo si legge una volta sola.
        assertThat(readings).isEqualTo(Map.of(A, 1, B, 1, C, 1, D, 1));
    }

    @Test
    @Tag("rf-10_01")
    @DisplayName("rf-10_01 la gravità efficace è la massima tra le segnalazioni attive")
    void maximumActiveSeverity() {
        // La massima non è né la prima né l'ultima segnalazione letta.
        report(A, "CVE-2026-0001", Severity.LOW);
        report(C, "CVE-2026-0002", Severity.HIGH);
        report(D, "CVE-2026-0003", Severity.MEDIUM);
        assertThat(service.securityStatus(A).effectiveSeverity()).contains(Severity.HIGH);
        assertThat(service.securityStatus(D).effectiveSeverity()).contains(Severity.MEDIUM);
    }

    @Test
    @Tag("rf-10_01")
    @DisplayName("rf-10_01 le segnalazioni sono ordinate per gravità decrescente")
    void entriesSortedBySeverity() {
        report(A, "CVE-2026-0001", Severity.MEDIUM);
        report(B, "CVE-2026-0002", Severity.LOW);
        report(C, "CVE-2026-0003", Severity.CRITICAL);
        report(D, "CVE-2026-0004", Severity.HIGH);
        assertThat(service.securityStatus(A).entries())
                .extracting(e -> e.report().severity(), SecurityStatus.Entry::origin)
                .containsExactly(
                        tuple(Severity.CRITICAL, C),
                        tuple(Severity.HIGH, D),
                        tuple(Severity.MEDIUM, A),
                        tuple(Severity.LOW, B));
    }

    @Test
    @Tag("rf-10_01")
    @DisplayName("rf-10_01 tra percorsi alternativi viene scelto il più corto")
    void shortestPath() {
        // Il percorso lungo passa da A, B e C; quello corto da shortcut. Si prova la dichiarazione in entrambi gli
        // ordini, così l'esito non dipende da quale ramo viene visitato per primo.
        String shortcut = "pkg:maven/x/shortcut@1.0.0";
        String longFirst = "pkg:maven/x/long-first@1.0.0";
        String shortFirst = "pkg:maven/x/short-first@1.0.0";
        registry.asAccount(REGISTRANT);
        registry.register(RegistrationRequest.dependency(shortcut, "", List.of(D)));
        registry.register(RegistrationRequest.dependency(longFirst, "", List.of(A, shortcut)));
        registry.register(RegistrationRequest.dependency(shortFirst, "", List.of(shortcut, A)));
        report(D, "CVE-2026-0001", Severity.HIGH);
        for (String root : List.of(longFirst, shortFirst)) {
            assertThat(service.securityStatus(root).entries())
                    .extracting(SecurityStatus.Entry::path)
                    .containsExactly(List.of(root, shortcut, D));
        }
    }

    @Test
    @Tag("rf-10_01")
    @DisplayName("rf-10_01 vulnerabile prevale su colpito, anche se la segnalazione ereditata è più grave")
    void vulnerableOverAffected() {
        report(B, "CVE-2026-0001", Severity.LOW);
        report(D, "CVE-2026-0002", Severity.CRITICAL);
        SecurityStatus b = service.securityStatus(B);
        assertThat(b.status()).isEqualTo(Status.VULNERABLE);
        assertThat(b.effectiveSeverity()).contains(Severity.CRITICAL);
        assertThat(b.entries()).extracting(SecurityStatus.Entry::origin).containsExactly(D, B);
        assertThat(service.securityStatus(A).status()).isEqualTo(Status.AFFECTED);
    }

    @Test
    @Tag("rf-08_10")
    @DisplayName("rf-08_10 lo stato si aggiorna tra interrogazioni successive dopo il ritiro")
    void statusUpdatedAfterWithdrawal() {
        report(D, "CVE-2026-0001", Severity.HIGH);
        assertThat(service.securityStatus(D).status()).isEqualTo(Status.VULNERABLE);
        assertThat(service.securityStatus(A).status()).isEqualTo(Status.AFFECTED);
        assertThat(service.securityStatus(A).effectiveSeverity()).contains(Severity.HIGH);

        new ReportingService(registry).withdraw(D, "CVE-2026-0001");

        assertThat(service.securityStatus(D).status()).isEqualTo(Status.CLEAN);
        assertThat(service.securityStatus(A).status()).isEqualTo(Status.CLEAN);
        assertThat(service.securityStatus(A).effectiveSeverity()).isEmpty();
    }

    @Test
    @Tag("rnf-13")
    @DisplayName("rnf-13 ogni interrogazione usa la forma canonica del PURL")
    void canonicalizedPurls() {
        String nonCanonical = " pkg:MAVEN/it.team34/level-c@1.0.0 ";
        report(C, "CVE-2026-0001", Severity.HIGH);
        assertThat(service.component(nonCanonical).orElseThrow().purl()).isEqualTo(C);
        assertThat(service.directDependencies(nonCanonical)).containsExactly(D);
        assertThat(service.directDependents(nonCanonical)).containsExactly(B);
        assertThat(service.transitiveDependencies(nonCanonical)).containsExactly(D);
        assertThat(service.transitiveDependents(nonCanonical)).containsExactly(B, A);

        SecurityStatus status = service.securityStatus(nonCanonical);
        assertThat(status.purl()).isEqualTo(C);
        assertThat(status.status()).isEqualTo(Status.VULNERABLE);
        // La mappa conserva come chiave il PURL ricevuto; lo stato riporta quello canonico.
        assertThat(service.securityStatus(List.of(nonCanonical))).isEqualTo(Map.of(nonCanonical, status));
    }

    @Test
    @Tag("rnf-13")
    @DisplayName("rnf-13 PURL nullo rifiutato con eccezione specifica")
    void nullPurl() {
        assertThatThrownBy(() -> service.securityStatus((String) null))
                .isInstanceOf(InvalidPurlException.class);
    }

    @Test
    @Tag("rnf-13")
    @DisplayName("rnf-13 ogni interrogazione rifiuta i PURL nulli o non validi")
    void invalidPurls() {
        for (String invalid : Arrays.asList(null, "", "ciao", "pkg:maven/x/a", "pkg:maven/x/a@")) {
            List<ThrowingCallable> queries = List.of(
                    () -> service.component(invalid),
                    () -> service.directDependencies(invalid),
                    () -> service.directDependents(invalid),
                    () -> service.transitiveDependencies(invalid),
                    () -> service.transitiveDependents(invalid),
                    () -> service.securityStatus(invalid),
                    () -> service.securityStatus(Arrays.asList(A, invalid)));
            assertThat(queries).allSatisfy(query -> assertThatThrownBy(query)
                    .isInstanceOf(InvalidPurlException.class)
                    .hasMessageContaining("\"" + invalid + "\""));
        }
    }
}
