package it.team34.begrape.plugin;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.RegistryUnreachableException;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.Scanner;
import it.team34.begrape.service.QueryService;
import it.team34.begrape.types.FindingSource;
import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.SecurityStatus;
import it.team34.begrape.types.Vulnerability;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Flusso del goal {@code verify} (§7.3), indipendente da Maven: il Mojo costruisce SBOM e configurazione
 * (passi 1–3) e delega qui.
 */
public class VerificationFlow {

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

    /** Errore che interrompe la build prima della decisione (registro irraggiungibile con fail attivo). */
    public static class Interruption extends BeGrapeException {
        public Interruption(BeGrapeException cause) {
            super(cause.reason(), cause.correctiveAction(), cause);
        }
    }

    /** {@code sbomFile} è il contenuto del file della SBOM: serve solo alla registrazione del progetto (passo 10, #37). */
    public Outcome run(SbomDocument sbom, byte[] sbomFile) {
        List<String> purls = sbom.purl();

        // 4. registro
        RegistryClient reader = factory.registry(Optional.empty());
        boolean registryAvailable = reader.isAvailable();
        Map<String, SecurityStatus> statuses = Map.of();
        if (!registryAvailable) {
            var e = new RegistryUnreachableException(config.nodeUrl());
            if (config.failIfRegistryUnreachable()) {
                throw new Interruption(new BeGrapeException(e.reason(), e.correctiveAction()
                        + "; oppure impostare begrape.failIfRegistryUnreachable=false per proseguire con la sola scansione"));
            }
            output.warning(e.getMessage() + ". Si prosegue con la sola scansione (begrape.failIfRegistryUnreachable=false)");
        } else {
            statuses = new QueryService(reader).securityStatus(purls);
        }

        // 5. scanner su tutta la SBOM, registrati e non
        Scanner scanner = factory.scanner();
        List<Vulnerability> found = List.of();
        List<String> notScanned = List.of();
        String header;
        if (scanner.isAvailable()) {
            found = scanner.scan(sbom);
            header = "Grype " + scanner.version() + ", base dati del " + scanner.databaseDate().orElse("(data non disponibile)");
        } else {
            notScanned = purls;
            header = "Grype non disponibile (" + config.grypePath() + "): si usano solo i dati del registro."
                    + " Azione: installare Grype ≥ 0.115.0 o indicarne il percorso con begrape.grypePath";
            output.warning(header);
        }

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
        writeReport(header, lines, notScanned, notRegistered, registryAvailable);

        // 7. decisione: qui si calcola soltanto, l'esito si restituisce dopo i passi 8–10
        List<ReportLine> exceeding = lines.stream().filter(l -> l.exceedsThreshold(config.threshold())).toList();
        boolean fails = !exceeding.isEmpty();

        // 8–10. registrazioni e segnalazioni (#37): vanno qui, perché in parte servono anche se la build fallirà
        boolean projectRegistered = false;

        String summary = fails
                ? exceeding.size() + " vulnerabilità con gravità ≥ " + config.threshold().text() + ": " + exceeding.stream()
                .map(l -> l.id() + " su " + l.component()).distinct().limit(10).toList()
                + ". Azione: aggiornare i componenti indicati nel report o, se accettato, alzare begrape.threshold"
                : "nessuna vulnerabilità con gravità ≥ " + config.threshold().text();
        return new Outcome(fails, summary, lines, notScanned, notRegistered, projectRegistered);
    }

    private void writeReport(String header, List<ReportLine> lines, List<String> notScanned,
                             List<String> notRegistered, boolean registryAvailable) {
        output.info("------------------------------------------------------------------------");
        output.info("BeGrape - report di sicurezza (soglia " + config.threshold().text() + ")");
        output.info("Scanner: " + header);
        output.info("Registro: " + (registryAvailable ? config.nodeUrl() + " " + config.registryAddress() : "non raggiungibile"));
        output.info("Vulnerabilità (" + lines.size() + "):");
        if (lines.isEmpty()) {
            output.info("  nessuna");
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
