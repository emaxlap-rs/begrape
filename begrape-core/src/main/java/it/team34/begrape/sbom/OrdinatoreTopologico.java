package it.team34.begrape.sbom;

import it.team34.begrape.errori.SbomNonValidaException;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Ordine di Kahn: ogni nodo dopo le sue dipendenze (rf-06_04). Gli archi verso nodi assenti si ignorano. */
public final class OrdinatoreTopologico {

    private OrdinatoreTopologico() {
    }

    public static List<String> ordina(List<String> nodi, Map<String, List<String>> dipendenze) {
        Map<String, Integer> mancanti = new LinkedHashMap<>();
        Map<String, List<String>> dipendenti = new LinkedHashMap<>();
        for (String n : nodi) {
            mancanti.put(n, 0);
            dipendenti.put(n, new ArrayList<>());
        }
        for (String n : nodi) {
            for (String d : dipendenze.getOrDefault(n, List.of())) {
                if (mancanti.containsKey(d)) {
                    mancanti.merge(n, 1, Integer::sum);
                    dipendenti.get(d).add(n);
                }
            }
        }
        var pronti = new ArrayDeque<String>();
        mancanti.forEach((n, k) -> {
            if (k == 0) {
                pronti.add(n);
            }
        });
        List<String> ordine = new ArrayList<>();
        while (!pronti.isEmpty()) {
            String n = pronti.poll();
            ordine.add(n);
            for (String m : dipendenti.get(n)) {
                if (mancanti.merge(m, -1, Integer::sum) == 0) {
                    pronti.add(m);
                }
            }
        }
        if (ordine.size() != mancanti.size()) {
            var nelCiclo = mancanti.entrySet().stream().filter(e -> e.getValue() > 0).map(Map.Entry::getKey).toList();
            throw new SbomNonValidaException("Il grafo delle dipendenze contiene un ciclo tra " + nelCiclo, null);
        }
        return ordine;
    }
}
