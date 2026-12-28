package it.team34.begrape.service;

import it.team34.begrape.archive.FileSystemArchive;
import it.team34.begrape.errors.ArchiveUnreachableException;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.ComponentAlreadyRegisteredException;
import it.team34.begrape.errors.DependencyNotRegisteredException;
import it.team34.begrape.errors.InvalidPurlException;
import it.team34.begrape.errors.InvalidSbomException;
import it.team34.begrape.errors.UnauthorizedAccountException;
import it.team34.begrape.interfaces.SbomArchive;
import it.team34.begrape.sbom.Sha256;
import it.team34.begrape.testkit.InMemoryArchive;
import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.Component;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.SbomDocument;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.IntStream;

import static it.team34.begrape.service.Graphs.A;
import static it.team34.begrape.service.Graphs.B;
import static it.team34.begrape.service.Graphs.C;
import static it.team34.begrape.service.Graphs.D;
import static it.team34.begrape.service.Graphs.chain;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RegistrationServiceTest {

    private static final byte[] FILE = "{\"bomFormat\":\"CycloneDX\"}".getBytes(StandardCharsets.UTF_8);

    @TempDir
    Path dir;

    private final List<String> warnings = new ArrayList<>();
    private final InMemoryArchive archive = new InMemoryArchive();
    private final InMemoryRegistryClient registry = Graphs.registry();
    private final RegistrationService service = new RegistrationService(registry, archive, warnings::add);

    @Test
    @Tag("rf-06_04")
    @DisplayName("rf-06_04 ogni componente è registrato dopo le sue dipendenze")
    void topologicalOrder() {
        service.registerSbom(chain(), Optional.empty());
        List<String> order = registry.receivedBatches().get(0).stream().map(RegistrationRequest::purl).toList();
        assertThat(order).containsExactly(D, C, B);
    }

    @Test
    @Tag("rf-06_08")
    @Tag("rf-06_11")
    @DisplayName("rf-06_08 rf-06_11 senza file del progetto si registrano solo le dipendenze, senza hash né riferimento")
    void onlyDependencies() {
        var outcome = service.registerSbom(chain(), Optional.empty());
        assertThat(outcome.registered()).isEqualTo(3);
        assertThat(outcome.projectRef()).isEmpty();
        assertThat(registry.component(A)).isEmpty();
        Component d = registry.component(D).orElseThrow();
        assertThat(d.sbomHash()).isEmpty();
        assertThat(d.sbomRef()).isEmpty();
        assertThat(d.license()).isEqualTo("Apache-2.0");
        assertThat(archive.fileCount()).isZero();
        assertThat(warnings).isEmpty();
    }

    @Test
    @Tag("rf-06_05")
    @Tag("rf-06_06")
    @DisplayName("rf-06_05 rf-06_06 il progetto si registra con SHA-256 e riferimento degli stessi byte archiviati")
    void projectWithHashAndReference() {
        var outcome = service.registerSbom(chain(), Optional.of(FILE));
        assertThat(outcome.registered()).isEqualTo(4);
        Component a = registry.component(A).orElseThrow();
        assertThat(a.sbomHash()).contains(Sha256.sha256(FILE));
        assertThat(a.sbomRef()).isPresent().isEqualTo(outcome.projectRef());
        assertThat(archive.retrieve(a.sbomRef().orElseThrow())).isEqualTo(FILE);
        assertThat(a.dependencies()).containsExactly(B);
    }

    @Test
    @Tag("rnf-28")
    @DisplayName("rnf-28 con l'archivio su file system il registro non contiene il percorso della cartella")
    void projectReferenceWithoutLocalPath() {
        var local = new RegistrationService(registry, new FileSystemArchive(dir), warnings::add);
        var outcome = local.registerSbom(chain(), Optional.of(FILE));
        assertThat(registry.component(A).orElseThrow().sbomRef()).isEqualTo(outcome.projectRef())
                .contains("file:" + Sha256.sha256(FILE) + ".json");
    }

    @Test
    @Tag("rnf-28")
    @DisplayName("rnf-28 la registrazione singola rifiuta un riferimento con un percorso locale, senza riportarlo")
    void rejectsLocalPath() {
        String hash = Sha256.sha256(FILE);
        for (String ref : List.of("file:/home/utente/x.json", "file:///home/utente/" + hash + ".json", "FILE:/home/utente/x.json",
                "file:../utente.json")) {
            assertThatThrownBy(() -> service.register(new RegistrationRequest(D, "MIT", Optional.of(hash), Optional.of(ref), List.of())))
                    .as(ref).isInstanceOf(BeGrapeException.class)
                    .hasMessageContaining("percorso locale").hasMessageContaining("Azione:").hasMessageNotContaining("utente");
        }
        assertThat(registry.componentCount()).isZero();
        service.register(new RegistrationRequest(D, "MIT", Optional.of(hash), Optional.of("file:" + hash + ".json"), List.of()));
        assertThat(registry.component(D).orElseThrow().sbomRef()).contains("file:" + hash + ".json");
    }

    @Test
    @Tag("rnf-28")
    @DisplayName("rnf-28 se un archivio esterno restituisce un percorso locale non si registra nulla")
    void externalArchiveWithLocalPath() {
        var external = new SbomArchive() {
            @Override
            public String store(byte[] sbom) {
                return "file:///home/utente/sbom.json";
            }

            @Override
            public byte[] retrieve(String sbomRef) {
                return FILE;
            }
        };
        assertThatThrownBy(() -> new RegistrationService(registry, external, warnings::add).registerSbom(chain(), Optional.of(FILE)))
                .isInstanceOf(BeGrapeException.class)
                .hasMessageContaining("percorso locale").hasMessageContaining("Azione:").hasMessageNotContaining("utente");
        assertThat(registry.componentCount()).isZero();
    }

    @Test
    @Tag("rf-06_05")
    @DisplayName("rf-06_05 se l'archivio non risponde non si registra nulla")
    void unreachableArchive() {
        archive.makeUnreachable();
        assertThatThrownBy(() -> service.registerSbom(chain(), Optional.of(FILE)))
                .isInstanceOf(ArchiveUnreachableException.class).hasMessageContaining("Azione:");
        assertThat(registry.componentCount()).isZero();
    }

    @Test
    @Tag("rf-06_07")
    @DisplayName("rf-06_07 ripetere la registrazione non crea duplicati")
    void repeatedRegistration() {
        service.registerSbom(chain(), Optional.empty());
        var second = service.registerSbom(chain(), Optional.empty());
        assertThat(second.registered()).isZero();
        assertThat(second.alreadyPresent()).isEqualTo(3);
        assertThat(registry.componentCount()).isEqualTo(3);
        assertThat(registry.directDependents(D)).containsExactly(C);
    }

    @Test
    @Tag("rf-06_07")
    @Tag("rf-11_03")
    @DisplayName("rf-06_07 rf-11_03 un progetto già registrato mantiene il suo riferimento e la nuova SBOM non si archivia")
    void projectAlreadyRegistered() {
        var first = service.registerSbom(chain(), Optional.of(FILE));
        var second = service.registerSbom(chain(), Optional.of("{\"serialNumber\":2}".getBytes(StandardCharsets.UTF_8)));
        assertThat(second.registered()).isZero();
        assertThat(second.alreadyPresent()).isEqualTo(4);
        assertThat(second.projectRef()).isPresent().isEqualTo(first.projectRef());
        assertThat(registry.component(A).orElseThrow().sbomHash()).contains(Sha256.sha256(FILE));
        assertThat(archive.fileCount()).isEqualTo(1);
    }

    @Test
    @Tag("rf-06_10")
    @DisplayName("rf-06_10 le versioni SNAPSHOT non si registrano e gli archi verso di loro si tolgono")
    void snapshot() {
        String snapshot = "pkg:maven/it.team34/lib@1.0-SNAPSHOT";
        var sbom = new SbomDocument(Optional.empty(), Map.of(B, "MIT", snapshot, "MIT"), Map.of(B, List.of(snapshot)));
        var outcome = service.registerSbom(sbom, Optional.empty());
        assertThat(outcome.discarded()).containsExactly(snapshot);
        assertThat(registry.component(snapshot)).isEmpty();
        assertThat(registry.component(B).orElseThrow().dependencies()).isEmpty();
        assertThat(warnings).hasSize(2).allMatch(w -> w.contains("Azione:"))
                .anyMatch(w -> w.contains("SNAPSHOT")).anyMatch(w -> w.contains("arco"));
    }

    @Test
    @Tag("rf-06_10")
    @DisplayName("rf-06_10 un progetto SNAPSHOT non si registra e la sua SBOM non si archivia")
    void snapshotProject() {
        String project = "pkg:maven/it.team34/app-a@1.0.0-SNAPSHOT";
        var sbom = new SbomDocument(Optional.of(project), Map.of(project, "MIT", D, "MIT"), Map.of(project, List.of(D)));
        var outcome = service.registerSbom(sbom, Optional.of(FILE));
        assertThat(outcome.discarded()).containsExactly(project);
        assertThat(outcome.projectRef()).isEmpty();
        assertThat(archive.fileCount()).isZero();
        assertThat(registry.component(D)).isPresent();
    }

    @Test
    @Tag("rf-06_10")
    @DisplayName("rf-06_10 anche la registrazione singola rifiuta una versione SNAPSHOT")
    void singleSnapshot() {
        assertThatThrownBy(() -> service.register(
                RegistrationRequest.dependency("pkg:maven/it.team34/lib@1.0-SNAPSHOT", "MIT", List.of())))
                .isInstanceOf(BeGrapeException.class).hasMessageContaining("SNAPSHOT").hasMessageContaining("Azione:");
        assertThat(registry.componentCount()).isZero();
    }

    @Test
    @Tag("rnf-13")
    @DisplayName("rnf-13 i purl non validi si scartano con avviso")
    void invalidPurl() {
        var sbom = new SbomDocument(Optional.empty(), Map.of("non-un-purl", "MIT", D, "MIT"), Map.of());
        var outcome = service.registerSbom(sbom, Optional.empty());
        assertThat(outcome.discarded()).containsExactly("non-un-purl");
        assertThat(outcome.registered()).isEqualTo(1);
        assertThat(warnings).singleElement().asString().contains("non-un-purl").contains("Azione:");
    }

    @Test
    @DisplayName("Un arco verso un componente assente dalla SBOM si toglie con un avviso")
    void dependencyMissingFromSbom() {
        var sbom = new SbomDocument(Optional.empty(), Map.of(C, "MIT"), Map.of(C, List.of(D)));
        assertThat(service.registerSbom(sbom, Optional.empty()).registered()).isEqualTo(1);
        assertThat(registry.component(C).orElseThrow().dependencies()).isEmpty();
        assertThat(warnings).singleElement().asString().contains(C).contains(D).contains("Azione:");
    }

    @Test
    @DisplayName("Un ciclo nel grafo è un errore della SBOM")
    void cycle() {
        var sbom = new SbomDocument(Optional.empty(), Map.of(B, "", C, ""), Map.of(B, List.of(C), C, List.of(B)));
        assertThatThrownBy(() -> service.registerSbom(sbom, Optional.empty()))
                .isInstanceOf(InvalidSbomException.class).hasMessageContaining("ciclo").hasMessageContaining("Azione:");
        assertThat(registry.componentCount()).isZero();
    }

    @Test
    @Tag("rf-06_02")
    @Tag("rf-05_03")
    @DisplayName("rf-06_02 rf-05_03 la registrazione singola rifiuta un purl già presente")
    void singleAlreadyRegistered() {
        service.register(RegistrationRequest.dependency(D, "MIT", List.of()));
        assertThatThrownBy(() -> service.register(RegistrationRequest.dependency(D, "MIT", List.of())))
                .isInstanceOf(ComponentAlreadyRegisteredException.class).hasMessageContaining(D);
    }

    @Test
    @Tag("rnf-13")
    @DisplayName("rnf-13 la registrazione singola usa la forma canonica dei purl e rifiuta quelli non validi")
    void singleCanonicalPurl() {
        service.register(RegistrationRequest.dependency(D, "MIT", List.of()));
        service.register(RegistrationRequest.dependency(" " + C.replace("pkg:maven", "pkg:MAVEN"), "MIT", List.of(D + " ")));
        assertThat(registry.component(C).orElseThrow().dependencies()).containsExactly(D);
        assertThatThrownBy(() -> service.register(RegistrationRequest.dependency("non-un-purl", "MIT", List.of())))
                .isInstanceOf(InvalidPurlException.class).hasMessageContaining("Azione:");
    }

    @Test
    @Tag("rf-06_03")
    @Tag("rf-05_03")
    @DisplayName("rf-06_03 rf-05_03 una dipendenza non registrata viene rifiutata")
    void missingDependency() {
        assertThatThrownBy(() -> service.register(RegistrationRequest.dependency(C, "MIT", List.of(D))))
                .isInstanceOf(DependencyNotRegisteredException.class).hasMessageContaining(D);
    }

    @Test
    @Tag("rf-12_01")
    @Tag("rf-05_03")
    @DisplayName("rf-12_01 rf-05_03 senza ruolo di registrante la registrazione è rifiutata")
    void missingRole() {
        registry.asAccount("0xestraneo");
        assertThatThrownBy(() -> service.registerSbom(chain(), Optional.empty()))
                .isInstanceOf(UnauthorizedAccountException.class).hasMessageContaining("REGISTRANT_ROLE");
    }

    @Test
    @DisplayName("§6.5 i lotti restano sotto 15M di gas stimato e 50 componenti")
    void batches() {
        List<RegistrationRequest> light = IntStream.range(0, 120)
                .mapToObj(i -> RegistrationRequest.dependency("pkg:maven/x/l" + i + "@1", "", List.of())).toList();
        assertThat(RegistrationService.batches(light)).extracting(List::size).containsExactly(50, 50, 20);

        List<String> many = IntStream.range(0, 40).mapToObj(i -> "pkg:maven/x/d" + i + "@1").toList();
        List<RegistrationRequest> heavy = IntStream.range(0, 10)
                .mapToObj(i -> RegistrationRequest.dependency("pkg:maven/x/p" + i + "@1", "", many)).toList();
        // 145k + 91k × 40 = 3.785.000 → 3 per lotto
        assertThat(RegistrationService.batches(heavy)).extracting(List::size).containsExactly(3, 3, 3, 1);
        assertThat(RegistrationService.batches(List.of())).isEmpty();
    }

    @Test
    @DisplayName("Un grafo di 120 componenti si registra in più lotti sequenziali")
    void largeGraph() {
        Map<String, String> licenses = new LinkedHashMap<>();
        Map<String, List<String>> edges = new LinkedHashMap<>();
        String previous = null;
        for (int i = 0; i < 120; i++) {
            String p = "pkg:maven/x/n" + i + "@1";
            licenses.put(p, "MIT");
            edges.put(p, previous == null ? List.of() : List.of(previous));
            previous = p;
        }
        var outcome = service.registerSbom(new SbomDocument(Optional.empty(), licenses, edges), Optional.empty());
        assertThat(outcome.registered()).isEqualTo(120);
        assertThat(registry.receivedBatches()).hasSize(3);
    }
}
