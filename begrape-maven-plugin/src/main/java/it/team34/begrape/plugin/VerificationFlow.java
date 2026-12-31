package it.team34.begrape.plugin;

import it.team34.begrape.errors.ArchiveUnreachableException;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.RegistryUnreachableException;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.Scanner;
import it.team34.begrape.service.QueryService;
import it.team34.begrape.service.RegistrationService;
import it.team34.begrape.service.ReportingService;
import it.team34.begrape.types.FindingSource;
import it.team34.begrape.types.Purl;
import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.SecurityStatus;
import it.team34.begrape.types.Vulnerability;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Flusso del goal {@code verify} (§7.3), indipendente da Maven: il Mojo costruisce SBOM e configurazione
 * (passi 1–3) e delega qui. Gli errori di registrazione e segnalazione diventano avvisi e non interrompono il
 * flusso; fanno eccezione il registro e l'archivio irraggiungibili, che in ogni passo seguono
 * {@code begrape.failIfRegistryUnreachable} (rf-04_04, rnf-06).
 */
public class VerificationFlow {

    private static final String WRITES_SKIPPED = "Le registrazioni e le segnalazioni rimanenti vengono saltate";

    private final PluginConfiguration config;
    private final AdapterFactory factory;
    private final Output output;

    public VerificationFlow(PluginConfiguration config, AdapterFactory factory, Output output) {
        this.config = config;
        this.factory = factory;
        this.output = output;
    }

    /** Esito: se {@code failed} il Mojo lancia MojoFailureException con {@code summary}. */
    public record Outcome(boolean failed, String summary, List<ReportLine> lines, List<String> notScanned,
                          List<String> notRegistered, boolean projectRegistered) {
    }

    /** Errore che interrompe la build: registro o archivio irraggiungibile con fail attivo. */
    public static class Interruption extends BeGrapeException {
        public Interruption(BeGrapeException cause) {
            super(cause.reason(), cause.correctiveAction(), cause);
        }
    }

    /** {@code sbomFile} è il contenuto del file della SBOM: serve solo alla registrazione del progetto (passo 10). */
    public Outcome run(SbomDocument sbom, byte[] sbomFile) {
        try (var registry = new RegistryAccess()) {
            return run(sbom, sbomFile, registry);
        }
    }

    private Outcome run(SbomDocument sbom, byte[] sbomFile, RegistryAccess registry) {
        List<String> purls = sbom.purl();

        // 4. registro: se cade durante la lettura gli stati già letti si scartano, perché incompleti
        RegistryClient reader = registry.client(Optional.empty());
        Map<String, SecurityStatus> statuses = registry.call(() -> {
            if (!reader.isAvailable()) {
                throw new RegistryUnreachableException(config.nodeUrl());
            }
            return new QueryService(reader).securityStatus(purls);
        }, Map.of(), "Si prosegue con la sola scansione");
        boolean registryRead = registry.isReachable();

        // 5. scanner su tutta la SBOM, registrati e non
        Scanner scanner = factory.scanner();
        boolean scanned = scanner.isAvailable();
        List<Vulnerability> found = scanned ? scanner.scan(sbom) : List.of();
        List<String> notScanned = scanned ? List.of() : purls;
        String header;
        if (scanned) {
            header = "Grype " + scanner.version() + ", base dati del " + scanner.databaseDate().orElse("(data non disponibile)");
        } else {
            header = "Grype non disponibile (" + config.grypePath() + "): "
                    + (registryRead ? "si usano solo i dati del registro." : "nessun controllo eseguito.")
                    + " Azione: installare Grype ≥ 0.115.0 o indicarne il percorso con begrape.grypePath";
            output.warning(header);
        }
        boolean checked = registryRead || scanned;

        // 6. report
        List<ReportLine> lines = new ArrayList<>();
        for (Vulnerability v : found) {
            lines.add(new ReportLine(v.purl(), v.id(), v.severity(), FindingSource.SCANNER, Optional.empty(), List.of(), false));
        }
        List<String> notRegistered = new ArrayList<>();
        for (var status : statuses.entrySet()) {
            SecurityStatus s = status.getValue();
            if (!s.isRegistered()) {
                notRegistered.add(status.getKey());
            }
            for (SecurityStatus.Entry e : s.entries()) {
                lines.add(new ReportLine(status.getKey(), e.report().vulnerabilityId(), e.report().severity(),
                        FindingSource.REGISTRY, Optional.of(e.origin()), e.path(), e.report().withdrawn()));
            }
        }
        lines.sort(Comparator.comparing(ReportLine::severity).reversed().thenComparing(ReportLine::component));
        writeReport(header, lines, notScanned, notRegistered, registryRead, checked);

        // 7. decisione: qui si calcola soltanto, l'esito si restituisce dopo i passi 8–10
        List<ReportLine> exceeding = lines.stream().filter(l -> l.exceedsThreshold(config.threshold())).toList();
        boolean fails = !exceeding.isEmpty();

        // 8. dipendenze (anche se la build fallirà: servono alle segnalazioni, rf-06_12)
        Optional<RegistryClient> registrant = registry.isReachable()
                ? config.registrantKey().map(k -> registry.client(Optional.of(k))) : Optional.empty();
        registrant.ifPresent(r -> registry.run(() -> attempt("Registrazione delle dipendenze", () -> {
            var outcome = registrationService(r).registerSbom(sbom, Optional.empty());
            output.info("BeGrape: dipendenze registrate " + outcome.registered() + ", già presenti " + outcome.alreadyPresent());
        })));

        // 9. segnalazioni delle vulnerabilità trovate da Grype (rf-08_08)
        if (registry.isReachable() && config.reporterKey().isPresent()) {
            RegistryClient reporter = registry.client(config.reporterKey());
            registry.run(() -> report(reader, reporter, found));
        }

        // 10. progetto: solo se la build non fallisce e la versione non è SNAPSHOT (rf-06_12)
        boolean projectRegistered = false;
        Optional<String> project = sbom.project();
        if (registry.isReachable() && registrant.isPresent()) {
            if (fails) {
                output.info("BeGrape: la build fallisce, il progetto non viene registrato (rf-06_12)");
            } else if (project.filter(Purl::isSnapshot).isPresent()) {
                output.info("BeGrape: " + project.get() + " è una SNAPSHOT e non viene registrato");
            } else if (project.isPresent()) {
                projectRegistered = registry.call(() -> registerProject(registrant.get(), sbom, sbomFile), false, WRITES_SKIPPED);
            }
        }

        String summary = fails
                ? exceeding.size() + " vulnerabilità con gravità ≥ " + config.threshold().text() + ": " + exceeding.stream()
                .map(l -> l.id() + " su " + l.component()).distinct().limit(10).toList()
                + ". Azione: aggiornare i componenti indicati nel report o, se accettato, alzare begrape.threshold"
                : checked ? "nessuna vulnerabilità con gravità ≥ " + config.threshold().text()
                : "nessun controllo eseguito, registro e Grype non sono disponibili. Azione: avviare il nodo del registro"
                + " o installare Grype e ripetere la build";
        return new Outcome(fails, summary, lines, notScanned, notRegistered, projectRegistered);
    }

    /**
     * Accesso al registro durante una verifica. Alla prima caduta, in qualunque passo, la build si interrompe oppure si
     * scrive un solo avviso e il registro non viene più contattato (rf-04_04, rnf-06). Alla fine chiude i client creati.
     */
    private final class RegistryAccess implements AutoCloseable {

        private final List<RegistryClient> clients = new ArrayList<>();
        private boolean reachable = true;

        RegistryClient client(Optional<String> key) {
            RegistryClient client = factory.registry(key);
            clients.add(client);
            return client;
        }

        boolean isReachable() {
            return reachable;
        }

        /** Da usare solo se {@link #isReachable()}; se il registro cade restituisce {@code fallback}. */
        <T> T call(Supplier<T> operation, T fallback, String consequence) {
            try {
                return operation.get();
            } catch (RegistryUnreachableException e) {
                reachable = false;
                if (config.failIfRegistryUnreachable()) {
                    throw new Interruption(new BeGrapeException(e.reason(), e.correctiveAction()
                            + "; oppure impostare begrape.failIfRegistryUnreachable=false per proseguire con la sola scansione", e));
                }
                output.warning(e.getMessage() + ". " + consequence + " (begrape.failIfRegistryUnreachable=false)");
                return fallback;
            }
        }

        void run(Runnable operation) {
            call(() -> {
                operation.run();
                return null;
            }, null, WRITES_SKIPPED);
        }

        @Override
        public void close() {
            for (RegistryClient client : clients) {
                if (client instanceof AutoCloseable c) {
                    try {
                        c.close();
                    } catch (Exception ignored) {
                        // chiusura best effort delle risorse di rete
                    }
                }
            }
        }
    }

    private RegistrationService registrationService(RegistryClient registrant) {
        return new RegistrationService(registrant, factory.archive(), output::warning);
    }

    private boolean registerProject(RegistryClient registrant, SbomDocument sbom, byte[] sbomFile) {
        try {
            var outcome = registrationService(registrant).registerSbom(sbom, Optional.of(sbomFile));
            output.info("BeGrape: progetto " + sbom.project().orElseThrow()
                    + (outcome.registered() > 0 ? " registrato con SBOM " + outcome.projectRef().orElse("")
                    : " già presente nel registro (hash non modificabile, rf-11_03)"));
            return outcome.registered() > 0;
        } catch (RegistryUnreachableException e) {
            throw e; // la gestisce RegistryAccess
        } catch (BeGrapeException e) {
            if (e instanceof ArchiveUnreachableException && config.failIfRegistryUnreachable()) {
                throw new Interruption(e);
            }
            output.warning("Registrazione del progetto non riuscita: " + e.getMessage());
            return false;
        }
    }

    /** Segnala le vulnerabilità non ancora presenti (né attive né ritirate) dei componenti registrati; ogni errore riguarda solo la sua segnalazione. */
    private void report(RegistryClient reader, RegistryClient reporter, List<Vulnerability> found) {
        var service = new ReportingService(reporter);
        Set<String> reported = new LinkedHashSet<>();

        try {
            for (Vulnerability v : found) {
                if (!v.severity().isReportable() || Purl.isSnapshot(v.purl()) || !Purl.isValid(v.purl())) {
                    continue;

                }
                attempt("Segnalazione di " + v.id() + " su " + v.purl(), () -> {
                    if (reader.component(Purl.canonicalize(v.purl())).isPresent() && !service.hasReport(v.purl(), v.id())) {
                        service.report(v.purl(), v.id(), v.severity());
                        reported.add(v.id() + " su " + v.purl());
                    }
                });
            }
        } finally {
            // anche se il registro cade a metà: quelle già inviate restano registrate
            if (!reported.isEmpty()) {
                output.info("BeGrape: segnalate al registro " + reported.size() + " vulnerabilità");
            }
        }
    }

    /** Esegue l'operazione; un errore diventa un avviso e il flusso prosegue (rf-05_03), tranne la caduta del registro. */
    private void attempt(String operation, Runnable action) {
        try {
            action.run();
        } catch (RegistryUnreachableException e) {
            throw e; // la gestisce RegistryAccess
        } catch (BeGrapeException e) {
            output.warning(operation + " non riuscita: " + e.getMessage());
        }
    }

    private void writeReport(String header, List<ReportLine> lines, List<String> notScanned,
                             List<String> notRegistered, boolean registryRead, boolean checked) {
        output.info("------------------------------------------------------------------------");
        output.info("BeGrape - report di sicurezza (soglia " + config.threshold().text() + ")");
        output.info("Scanner: " + header);
        output.info("Registro: " + (registryRead ? config.nodeUrl() + " " + config.registryAddress() : "non raggiungibile"));
        output.info("Vulnerabilità (" + lines.size() + "):");
        if (lines.isEmpty()) {
            output.info(checked ? "  nessuna" : "  nessun controllo eseguito");
        }
        for (ReportLine l : lines) {
            String t = "  " + l.text();
            if (l.exceedsThreshold(config.threshold())) {
                output.warning(t);
            } else {
                output.info(t);
            }
        }
        if (!notScanned.isEmpty()) {
            output.info("Componenti non analizzati dallo scanner (" + notScanned.size() + "):");
            notScanned.forEach(p -> output.info("  " + p));
        }
        if (!notRegistered.isEmpty()) {
            output.info("Componenti non registrati nel registro (" + notRegistered.size() + "):");
            notRegistered.forEach(p -> output.info("  " + p));
        }
        output.info("------------------------------------------------------------------------");
    }
}
