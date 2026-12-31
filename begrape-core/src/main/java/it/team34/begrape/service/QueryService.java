package it.team34.begrape.service;

import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.types.Component;
import it.team34.begrape.types.Purl;
import it.team34.begrape.types.SecurityStatus;
import it.team34.begrape.types.SecurityStatus.Entry;
import it.team34.begrape.types.SecurityStatus.Status;
import it.team34.begrape.types.Severity;
import it.team34.begrape.types.VulnerabilityReport;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/** Letture dal registro (rf-07_*, rf-10_01). Non richiede credenziali. */
public class QueryService {
    private final RegistryClient registry;

    public QueryService(RegistryClient registry) {
        this.registry = registry;
    }

    public Optional<Component> component(String purl) {
        return registry.component(Purl.canonicalize(purl));
    }

    public List<String> directDependencies(String purl) {
        return registry.directDependencies(Purl.canonicalize(purl));
    }

    public List<String> directDependents(String purl) {
        return registry.directDependents(Purl.canonicalize(purl));
    }

    /** Tutte e sole le dipendenze transitive, ciascuna una volta, radice esclusa (rf-07_03). */
    public List<String> transitiveDependencies(String purl) {
        return List.copyOf(visit(Purl.canonicalize(purl), registry::directDependencies).keySet());
    }

    /** Tutti e soli i dipendenti transitivi (rf-07_05). */
    public List<String> transitiveDependents(String purl) {
        return List.copyOf(visit(Purl.canonicalize(purl), registry::directDependents).keySet());
    }

    public SecurityStatus securityStatus(String purl) {
        // singletonList ammette null, che viene poi rifiutato dalla canonicalizzazione con InvalidPurlException.
        return securityStatus(Collections.singletonList(purl)).values().iterator().next();
    }

    /**
     * Stato di sicurezza di più componenti in una sola lettura: le segnalazioni di ogni nodo si leggono una volta
     * per chiamata (nessuna cache tra chiamate, così un ritiro si vede subito).
     */
    public Map<String, SecurityStatus> securityStatus(Collection<String> purls) {
        Map<String, List<VulnerabilityReport>> readings = new HashMap<>();
        Map<String, SecurityStatus> result = new LinkedHashMap<>();
        for (String p : purls) {
            String canonical = Purl.canonicalize(p);
            result.put(p, status(canonical, readings));
        }
        return result;
    }

    private SecurityStatus status(String purl, Map<String, List<VulnerabilityReport>> readings) {
        if (registry.component(purl).isEmpty()) {
            return SecurityStatus.notRegistered(purl);
        }
        Map<String, String> predecessor = new LinkedHashMap<>();
        predecessor.put(purl, null);
        predecessor.putAll(visit(purl, registry::directDependencies));
        List<Entry> entries = new ArrayList<>();
        boolean own = false;
        boolean inherited = false;
        Optional<Severity> max = Optional.empty();
        for (String node : predecessor.keySet()) {
            for (VulnerabilityReport report : readings.computeIfAbsent(node, registry::reports)) {
                entries.add(new Entry(report, node, path(node, predecessor)));
                if (report.isActive()) {
                    own |= node.equals(purl);
                    inherited |= !node.equals(purl);
                    if (max.isEmpty() || report.severity().compareTo(max.get()) > 0) {
                        max = Optional.of(report.severity());
                    }
                }
            }
        }
        entries.sort(Comparator.comparing((Entry e) -> e.report().severity()).reversed());
        Status status = own ? Status.VULNERABLE : inherited ? Status.AFFECTED : Status.CLEAN;
        return new SecurityStatus(purl, status, max, entries);
    }

    /** Percorso dalla radice al nodo, ricostruito dai predecessori della visita in ampiezza (il più corto). */
    private static List<String> path(String node, Map<String, String> predecessor) {
        var path = new ArrayDeque<String>();
        for (String n = node; n != null; n = predecessor.get(n)) {
            path.addFirst(n);
        }
        return List.copyOf(path);
    }

    /** Visita in ampiezza; restituisce i nodi raggiunti (radice esclusa) con il loro predecessore. */
    private static Map<String, String> visit(String root, Function<String, List<String>> neighbors) {
        Map<String, String> predecessor = new LinkedHashMap<>();
        var visited = new LinkedHashSet<String>();
        visited.add(root);
        var queue = new ArrayDeque<String>();
        queue.add(root);
        while (!queue.isEmpty()) {
            String n = queue.poll();
            for (String m : neighbors.apply(n)) {
                if (visited.add(m)) {
                    predecessor.put(m, n);
                    queue.add(m);
                }
            }
        }
        return predecessor;
    }
}
