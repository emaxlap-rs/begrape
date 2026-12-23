package it.team34.begrape.service;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.Scanner;
import it.team34.begrape.types.Purl;
import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.Vulnerability;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

/** Riscansione dei componenti registrati e segnalazione delle nuove vulnerabilità (rf-14_01). */
public class RescanService {

    private final RegistryClient registry;
    private final Scanner scanner;
    private final ReportingService reporting;
    private final Consumer<String> warnings;

    public RescanService(RegistryClient registry, Scanner scanner, Consumer<String> warnings) {
        this.registry = registry;
        this.scanner = scanner;
        this.reporting = new ReportingService(registry);
        this.warnings = warnings;
    }

    public record Summary(int components, int newReports, int alreadyPresent, int ignored, int errors) {
    }

    public Summary run() {
        if (!scanner.isAvailable()) {
            throw new BeGrapeException("Lo scanner non è disponibile",
                    "installare Grype ≥ 0.115.0 o indicarne il percorso con begrape.grypePath / BEGRAPE_GRYPE_PATH");
        }
        Map<String, String> licenses = new LinkedHashMap<>();
        long n = registry.componentCount();
        for (long i = 0; i < n; i++) {
            licenses.put(registry.purlAt(i), "NOASSERTION");
        }
        List<Vulnerability> found = scanner.scan(new SbomDocument(Optional.empty(), licenses, Map.of()));
        int newReports = 0;
        int alreadyPresent = 0;
        int ignored = 0;
        int errors = 0;
        for (Vulnerability v : found) {
            String purl = Purl.isValid(v.purl()) ? Purl.canonicalize(v.purl()) : v.purl();
            if (!v.severity().isReportable() || !licenses.containsKey(purl)) {
                ignored++;
            } else {
                try {
                    if (registry.isActivelyReported(purl, ReportingService.normalizeId(v.id()))) {
                        alreadyPresent++;
                    } else {
                        reporting.report(purl, v.id(), v.severity());
                        newReports++;
                    }
                } catch (BeGrapeException e) {
                    warnings.accept("Segnalazione di " + v.id() + " su " + purl + " non riuscita: " + e.getMessage());
                    errors++;
                }
            }
        }
        return new Summary((int) n, newReports, alreadyPresent, ignored, errors);
    }
}
