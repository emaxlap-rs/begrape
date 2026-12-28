package it.team34.begrape.service;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.SbomArchive;
import it.team34.begrape.sbom.Sha256;
import it.team34.begrape.sbom.TopologicalSorter;
import it.team34.begrape.types.Component;
import it.team34.begrape.types.Purl;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.SbomDocument;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.regex.Pattern;

/** Registrazione dei componenti (rf-06_*). */
public class RegistrationService {

    /** Gas per componente: 145.000 + 91.000 × dipendenze (§6.5). La base copre un purl in storage fino a 96 caratteri. */
    static final long BASE_GAS = 145_000;
    static final long GAS_PER_DEPENDENCY = 91_000;
    /** Metà del limite di blocco di 30M. */
    static final long MAX_BATCH_GAS = 15_000_000;
    /** Tetto per la dimensione in byte della transazione. */
    static final int MAX_BATCH_COMPONENTS = 50;
    /** Unica forma ammessa per un riferimento {@code file:}: il nome del file, senza cartelle (rnf-28). */
    private static final Pattern FILE_REFERENCE = Pattern.compile("file:[0-9a-f]{64}\\.json");

    private final RegistryClient registry;
    private final SbomArchive archive;
    private final Consumer<String> warnings;

    public RegistrationService(RegistryClient registry, SbomArchive archive, Consumer<String> warnings) {
        this.registry = registry;
        this.archive = archive;
        this.warnings = warnings;
    }

    /**
     * Esito di registerSbom: registrati ora, già presenti (o saltati dal contratto), scartati dalla libreria.
     * {@code projectRef} è il riferimento scritto nel registro per il progetto.
     */
    public record Outcome(int registered, int alreadyPresent, List<String> discarded, Optional<String> projectRef) {
    }

    /**
     * Registra i componenti della SBOM in ordine topologico. Il progetto si registra solo se è presente
     * {@code projectSbomFile}, con hash SHA-256 e riferimento degli stessi byte archiviati (rf-06_05, rf-06_06).
     * Se il progetto è già registrato il file non si archivia: hash e riferimento non sono modificabili (rf-11_03).
     */
    public Outcome registerSbom(SbomDocument sbom, Optional<byte[]> projectSbomFile) {
        List<String> discarded = new ArrayList<>();
        Map<String, List<String>> edges = selectComponents(sbom, projectSbomFile.isPresent(), discarded);
        removeMissingDependencies(edges, discarded);

        Optional<String> projectRef = Optional.empty();
        int alreadyPresent = 0;
        List<RegistrationRequest> requests = new ArrayList<>();
        for (String purl : TopologicalSorter.sort(List.copyOf(edges.keySet()), edges)) {
            if (!isProject(sbom, purl)) {
                requests.add(RegistrationRequest.dependency(purl, sbom.licenseOf(purl), edges.get(purl)));
                continue;
            }
            Optional<Component> registered = registry.component(purl);
            if (registered.isPresent()) {
                projectRef = registered.get().sbomRef();
                alreadyPresent++;
            } else {
                byte[] file = projectSbomFile.orElseThrow();
                String ref = archive.store(file);
                rejectLocalPath(ref); // l'archivio può essere esterno alla libreria
                projectRef = Optional.of(ref);
                requests.add(new RegistrationRequest(purl, sbom.licenseOf(purl), Optional.of(Sha256.sha256(file)),
                        projectRef, edges.get(purl)));
            }
        }
        int added = 0;
        for (List<RegistrationRequest> batch : batches(requests)) {
            added += registry.registerBatch(batch); // sequenziale: il client attende la ricevuta
        }
        return new Outcome(added, alreadyPresent + requests.size() - added, List.copyOf(discarded), projectRef);
    }

    private static boolean isProject(SbomDocument sbom, String purl) {
        return sbom.project().filter(purl::equals).isPresent();
    }

    /** Componenti da registrare con le loro dipendenze; quelli non registrabili finiscono in {@code discarded}, con avviso. */
    private Map<String, List<String>> selectComponents(SbomDocument sbom, boolean withProject, List<String> discarded) {
        Map<String, List<String>> edges = new LinkedHashMap<>();
        for (String purl : sbom.purl()) {
            if (isProject(sbom, purl) && !withProject) {
                continue;
            }
            if (Purl.isSnapshot(purl)) {
                warnings.accept("Il componente " + purl + " è una versione SNAPSHOT e non viene registrato."
                        + " Azione: registrare solo versioni di rilascio");
                discarded.add(purl);
            } else if (!Purl.isValid(purl)) {
                warnings.accept("Il componente " + purl + " non ha un purl valido e non viene registrato."
                        + " Azione: correggere l'identificativo nella SBOM");
                discarded.add(purl);
            } else {
                edges.put(purl, sbom.dependenciesOf(purl));
            }
        }
        return edges;
    }

    /** Toglie, con avviso, gli archi verso componenti che non si registrano: il contratto annullerebbe l'intero lotto. */
    private void removeMissingDependencies(Map<String, List<String>> edges, List<String> discarded) {
        for (var entry : edges.entrySet()) {
            List<String> kept = new ArrayList<>();
            for (String d : entry.getValue()) {
                if (edges.containsKey(d)) {
                    kept.add(d);
                } else if (discarded.contains(d)) {
                    warnings.accept("L'arco " + entry.getKey() + " → " + d + " non viene registrato perché la dipendenza"
                            + " è stata scartata. Azione: usare versioni di rilascio per le dipendenze");
                } else {
                    warnings.accept("L'arco " + entry.getKey() + " → " + d + " non viene registrato perché la dipendenza"
                            + " non è tra i componenti della SBOM. Azione: rigenerare la SBOM con tutti i componenti");
                }
            }
            entry.setValue(kept);
        }
    }

    /** Registrazione di un singolo componente: rifiuta un purl già presente (rf-06_02, rf-05_03) o SNAPSHOT (rf-06_10). */
    public String register(RegistrationRequest request) {
        String purl = Purl.canonicalize(request.purl());
        if (Purl.isSnapshot(purl)) {
            throw new BeGrapeException("Il componente " + purl + " è una versione SNAPSHOT e non può essere registrato",
                    "registrare solo versioni di rilascio");
        }
        request.sbomRef().ifPresent(RegistrationService::rejectLocalPath);
        List<String> dependencies = request.dependencies().stream().map(Purl::canonicalize).toList();
        return registry.register(new RegistrationRequest(purl, request.license(), request.sbomHash(),
                request.sbomRef(), dependencies));
    }

    /** Il registro è pubblico e non modificabile: un percorso locale può contenere il nome dell'utente (rnf-28). */
    private static void rejectLocalPath(String sbomRef) {
        if (sbomRef.regionMatches(true, 0, "file:", 0, "file:".length()) && !FILE_REFERENCE.matcher(sbomRef).matches()) {
            throw new BeGrapeException("Il riferimento della SBOM contiene un percorso locale e non può essere registrato",
                    "usare un riferimento senza cartelle, nella forma file:<sha256>.json oppure ipfs://<cid>");
        }
    }

    /** Lotti sotto 15M di gas stimato e al massimo 50 componenti (§6.5). */
    static List<List<RegistrationRequest>> batches(List<RegistrationRequest> requests) {
        List<List<RegistrationRequest>> batches = new ArrayList<>();
        List<RegistrationRequest> current = new ArrayList<>();
        long gas = 0;
        for (RegistrationRequest r : requests) {
            long estimate = BASE_GAS + GAS_PER_DEPENDENCY * r.dependencies().size();
            if (!current.isEmpty() && (gas + estimate > MAX_BATCH_GAS || current.size() == MAX_BATCH_COMPONENTS)) {
                batches.add(current);
                current = new ArrayList<>();
                gas = 0;
            }
            current.add(r);
            gas += estimate;
        }
        if (!current.isEmpty()) {
            batches.add(current);
        }
        return batches;
    }
}
