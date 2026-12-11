package it.team34.begrape.servizi;

import it.team34.begrape.dominio.Componente;
import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.dominio.Purl;
import it.team34.begrape.dominio.Segnalazione;
import it.team34.begrape.dominio.StatoSicurezza;
import it.team34.begrape.dominio.StatoSicurezza.Stato;
import it.team34.begrape.dominio.StatoSicurezza.Voce;
import it.team34.begrape.porte.ClientRegistro;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;

/** Letture dal registro (rf-07_*, rf-10_01). Non richiede credenziali. */
public class ServizioInterrogazione {

    private final ClientRegistro registro;

    public ServizioInterrogazione(ClientRegistro registro) {
        this.registro = registro;
    }

    public Optional<Componente> componente(String purl) {
        return registro.componente(Purl.canonico(purl));
    }

    public List<String> dipendenzeDirette(String purl) {
        return registro.dipendenzeDirette(Purl.canonico(purl));
    }

    public List<String> dipendentiDiretti(String purl) {
        return registro.dipendentiDiretti(Purl.canonico(purl));
    }

    /** Tutte e sole le dipendenze transitive, ciascuna una volta, radice esclusa (rf-07_03). */
    public List<String> dipendenzeTransitive(String purl) {
        return List.copyOf(visita(Purl.canonico(purl), registro::dipendenzeDirette).keySet());
    }

    /** Tutti e soli i dipendenti transitivi (rf-07_05). */
    public List<String> dipendentiTransitivi(String purl) {
        return List.copyOf(visita(Purl.canonico(purl), registro::dipendentiDiretti).keySet());
    }

    public StatoSicurezza statoSicurezza(String purl) {
        return statoSicurezza(List.of(purl)).values().iterator().next();
    }

    /**
     * Stato di sicurezza di più componenti in una sola lettura: le segnalazioni di ogni nodo si leggono una volta
     * per chiamata (nessuna cache tra chiamate, così un ritiro si vede subito).
     */
    public Map<String, StatoSicurezza> statoSicurezza(Collection<String> purl) {
        Map<String, List<Segnalazione>> letture = new HashMap<>();
        Map<String, StatoSicurezza> risultato = new LinkedHashMap<>();
        for (String p : purl) {
            String canonico = Purl.canonico(p);
            risultato.put(p, stato(canonico, letture));
        }
        return risultato;
    }

    private StatoSicurezza stato(String purl, Map<String, List<Segnalazione>> letture) {
        if (registro.componente(purl).isEmpty()) {
            return StatoSicurezza.nonRegistrato(purl);
        }
        Map<String, String> predecessore = new LinkedHashMap<>();
        predecessore.put(purl, null);
        predecessore.putAll(visita(purl, registro::dipendenzeDirette));
        List<Voce> voci = new ArrayList<>();
        boolean proprie = false;
        boolean ereditate = false;
        Optional<Gravita> massima = Optional.empty();
        for (String nodo : predecessore.keySet()) {
            for (Segnalazione s : letture.computeIfAbsent(nodo, registro::segnalazioni)) {
                voci.add(new Voce(s, nodo, percorso(nodo, predecessore)));
                if (s.attiva()) {
                    proprie |= nodo.equals(purl);
                    ereditate |= !nodo.equals(purl);
                    if (massima.isEmpty() || s.gravita().compareTo(massima.get()) > 0) {
                        massima = Optional.of(s.gravita());
                    }
                }
            }
        }
        voci.sort(Comparator.comparing((Voce v) -> v.segnalazione().gravita()).reversed());
        Stato stato = proprie ? Stato.VULNERABILE : ereditate ? Stato.COLPITO : Stato.INTEGRO;
        return new StatoSicurezza(purl, stato, massima, voci);
    }

    /** Percorso dalla radice al nodo, ricostruito dai predecessori della visita in ampiezza (il più corto). */
    private static List<String> percorso(String nodo, Map<String, String> predecessore) {
        var percorso = new ArrayDeque<String>();
        for (String n = nodo; n != null; n = predecessore.get(n)) {
            percorso.addFirst(n);
        }
        return List.copyOf(percorso);
    }

    /** Visita in ampiezza; restituisce i nodi raggiunti (radice esclusa) con il loro predecessore. */
    private static Map<String, String> visita(String radice, Function<String, List<String>> vicini) {
        Map<String, String> predecessore = new LinkedHashMap<>();
        var visti = new LinkedHashSet<String>();
        visti.add(radice);
        var coda = new ArrayDeque<String>();
        coda.add(radice);
        while (!coda.isEmpty()) {
            String n = coda.poll();
            for (String m : vicini.apply(n)) {
                if (visti.add(m)) {
                    predecessore.put(m, n);
                    coda.add(m);
                }
            }
        }
        return predecessore;
    }
}
