package it.team34.begrape.service;

import it.team34.begrape.archive.FileSystemArchive;
import it.team34.begrape.sbom.Sha256;
import it.team34.begrape.testkit.InMemoryArchive;
import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.IntegrityOutcome;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class IntegrityServiceTest {

    private static final String PROJECT = "pkg:maven/it.team34/app-a@1.0.0";
    private static final String DEPENDENCY = "pkg:maven/it.team34/level-d@1.0.0";
    private static final String REGISTRANT = "0xregistrant";
    private static final byte[] SBOM = "sbom".getBytes(StandardCharsets.UTF_8);

    @TempDir
    Path dir;

    private final InMemoryArchive archive = new InMemoryArchive();
    private final InMemoryRegistryClient registry = new InMemoryRegistryClient()
            .withRole(Role.REGISTRANT, REGISTRANT).asAccount(REGISTRANT);
    private final IntegrityService service = new IntegrityService(registry, archive);

    /** Registra una dipendenza senza SBOM e il progetto con la SBOM archiviata; restituisce il riferimento. */
    private String registerProject() {
        String ref = archive.store(SBOM);
        registry.register(RegistrationRequest.dependency(DEPENDENCY, "Apache-2.0", List.of()));
        registry.register(new RegistrationRequest(PROJECT, "Apache-2.0", Optional.of(Sha256.sha256(SBOM)),
                Optional.of(ref), List.of(DEPENDENCY)));
        return ref;
    }

    @Test
    @Tag("rf-11_01")
    @DisplayName("rf-11_01 SBOM integra: conforme")
    void compliant() {
        registerProject();
        var r = service.verify(PROJECT);
        assertThat(r.outcome()).isEqualTo(IntegrityOutcome.COMPLIANT);
        assertThat(r.expectedHash()).contains(Sha256.sha256(SBOM)).isEqualTo(r.computedHash());
        assertThat(r.registeredAt()).isPresent();
    }

    @Test
    @Tag("rf-11_01")
    @Tag("rf-11_02")
    @DisplayName("rf-11_01 rf-11_02 SBOM alterata: non conforme")
    void notCompliant() {
        String ref = registerProject();
        archive.tamper(ref);
        var r = service.verify(PROJECT);
        assertThat(r.outcome()).isEqualTo(IntegrityOutcome.NOT_COMPLIANT);
        assertThat(r.expectedHash()).contains(Sha256.sha256(SBOM));
        assertThat(r.computedHash()).contains(Sha256.sha256(archive.retrieve(ref)));
        assertThat(r.registeredAt()).isPresent();
    }

    @Test
    @Tag("rf-11_02")
    @DisplayName("rf-11_02 non registrato, senza SBOM o archivio irraggiungibile: non verificabile")
    void notVerifiable() {
        registerProject();
        assertThat(service.verify("pkg:maven/x/no@1").outcome()).isEqualTo(IntegrityOutcome.NOT_VERIFIABLE);
        assertThat(service.verify(DEPENDENCY).outcome()).isEqualTo(IntegrityOutcome.NOT_VERIFIABLE);
        archive.makeUnreachable();
        var r = service.verify(PROJECT);
        assertThat(r.outcome()).isEqualTo(IntegrityOutcome.NOT_VERIFIABLE);
        assertThat(r.reason()).contains("non recuperabile");
        assertThat(r.registeredAt()).isPresent();
        assertThat(r.expectedHash()).contains(Sha256.sha256(SBOM));
        assertThat(r.computedHash()).isEmpty();
    }

    @Test
    @Tag("rf-11_01")
    @Tag("rf-11_02")
    @Tag("rnf-28")
    @DisplayName("rf-11_01 rf-11_02 rnf-28 archivio su file system: tutti gli esiti con il riferimento senza percorso")
    void fileSystemArchive() throws IOException {
        Path directory = dir.resolve("archive");
        var local = new FileSystemArchive(directory);
        String ref = local.store(SBOM);
        registry.register(new RegistrationRequest(PROJECT, "Apache-2.0", Optional.of(Sha256.sha256(SBOM)),
                Optional.of(ref), List.of()));
        assertThat(new IntegrityService(registry, local).verify(PROJECT).outcome()).isEqualTo(IntegrityOutcome.COMPLIANT);
        var otherFolder = new IntegrityService(registry, new FileSystemArchive(dir.resolve("other")));
        assertThat(otherFolder.verify(PROJECT).outcome()).isEqualTo(IntegrityOutcome.NOT_VERIFIABLE);

        Path file = directory.resolve(Sha256.sha256(SBOM) + ".json");
        Files.writeString(file, "alterata");
        assertThat(new IntegrityService(registry, local).verify(PROJECT).outcome()).isEqualTo(IntegrityOutcome.NOT_COMPLIANT);
        Files.delete(file);
        assertThat(new IntegrityService(registry, local).verify(PROJECT).outcome()).isEqualTo(IntegrityOutcome.NOT_VERIFIABLE);
    }
}
