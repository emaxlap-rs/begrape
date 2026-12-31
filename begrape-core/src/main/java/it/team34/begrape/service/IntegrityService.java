package it.team34.begrape.service;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.SbomArchive;
import it.team34.begrape.sbom.Sha256;
import it.team34.begrape.types.Component;
import it.team34.begrape.types.IntegrityOutcome;
import it.team34.begrape.types.IntegrityResult;
import it.team34.begrape.types.Purl;

import java.util.Optional;

/** Verifica di integrità della SBOM archiviata (rf-11_01, rf-11_02). */
public class IntegrityService {

    private final RegistryClient registry;
    private final SbomArchive archive;

    public IntegrityService(RegistryClient registry, SbomArchive archive) {
        this.registry = registry;
        this.archive = archive;
    }

    public IntegrityResult verify(String purl) {
        Optional<Component> c = registry.component(Purl.canonicalize(purl));
        if (c.isEmpty()) {
            return new IntegrityResult(IntegrityOutcome.NOT_VERIFIABLE, Optional.empty(), Optional.empty(),
                    Optional.empty(), "componente non registrato");
        }
        Component comp = c.get();
        if (comp.sbomHash().isEmpty() || comp.sbomRef().isEmpty()) {
            return new IntegrityResult(IntegrityOutcome.NOT_VERIFIABLE, Optional.of(comp.registeredAt()),
                    comp.sbomHash(), Optional.empty(), "componente registrato senza SBOM propria");
        }
        byte[] file;
        try {
            file = archive.retrieve(comp.sbomRef().get());
        } catch (BeGrapeException e) {
            return new IntegrityResult(IntegrityOutcome.NOT_VERIFIABLE, Optional.of(comp.registeredAt()),
                    comp.sbomHash(), Optional.empty(), "SBOM non recuperabile: " + e.getMessage());
        }
        String computed = Sha256.sha256(file);
        boolean matches = computed.equalsIgnoreCase(comp.sbomHash().get());
        return new IntegrityResult(matches ? IntegrityOutcome.COMPLIANT : IntegrityOutcome.NOT_COMPLIANT,
                Optional.of(comp.registeredAt()), comp.sbomHash(), Optional.of(computed),
                matches ? "hash coincidente" : "la SBOM archiviata è stata alterata");
    }
}
