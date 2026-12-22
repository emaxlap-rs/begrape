package it.team34.begrape.sbom;

import it.team34.begrape.errors.InvalidSbomException;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Algoritmo di Kahn: ogni nodo segue le proprie dipendenze (rf-06_04).
 * Gli archi diretti verso nodi assenti vengono ignorati.
 */
public final class TopologicalSorter {

    private TopologicalSorter() {
    }

    public static List<String> sort(
            List<String> nodes,
            Map<String, List<String>> dependencies) {

        Map<String, Integer> remaining = new LinkedHashMap<>();
        Map<String, List<String>> dependents = new LinkedHashMap<>();

        for (String n : nodes) {
            remaining.put(n, 0);
            dependents.put(n, new ArrayList<>());
        }

        for (String n : nodes) {
            for (String d : dependencies.getOrDefault(n, List.of())) {
                if (remaining.containsKey(d)) {
                    remaining.merge(n, 1, Integer::sum);
                    dependents.get(d).add(n);
                }
            }
        }

        var ready = new ArrayDeque<String>();

        remaining.forEach((n, k) -> {
            if (k == 0) {
                ready.add(n);
            }
        });

        List<String> order = new ArrayList<>();

        while (!ready.isEmpty()) {
            String n = ready.poll();
            order.add(n);

            for (String m : dependents.get(n)) {
                if (remaining.merge(m, -1, Integer::sum) == 0) {
                    ready.add(m);
                }
            }
        }

        if (order.size() != remaining.size()) {
            var blockedNodes = remaining.entrySet().stream()
                    .filter(e -> e.getValue() > 0)
                    .map(Map.Entry::getKey)
                    .toList();

            throw new InvalidSbomException(
                    "Il grafo delle dipendenze contiene un ciclo tra " + blockedNodes,
                    null);
        }

        return order;
    }
}
