package it.team34.begrape.servizi;

import it.team34.begrape.dominio.DocumentoSbom;
import it.team34.begrape.dominio.Purl;
import it.team34.begrape.dominio.RichiestaRegistrazione;
import it.team34.begrape.porte.ArchivioSbom;
import it.team34.begrape.porte.ClientRegistro;
import it.team34.begrape.sbom.Impronta;
import it.team34.begrape.sbom.OrdinatoreTopologico;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

/** Registrazione dei componenti (rf-06_*). */
public class ServizioRegistrazione {

    /** Stima del gruppo: 53.000 + 91.000 × dipendenze gas per componente (§6.5). */
    static final long GAS_BASE = 53_000;
    static final long GAS_PER_DIPENDENZA = 91_000;
    /** Metà del limite di blocco di 30M. */
    static final long GAS_MASSIMO_LOTTO = 15_000_000;
    /** Tetto per la dimensione in byte della transazione. */
    static final int MASSIMO_COMPONENTI_LOTTO = 50;

    private final ClientRegistro registro;
    private final ArchivioSbom archivio;
    private final Consumer<String> avvisi;

    public ServizioRegistrazione(ClientRegistro registro, ArchivioSbom archivio, Consumer<String> avvisi) {
        this.registro = registro;
        this.archivio = archivio;
        this.avvisi = avvisi;
    }

    /** Esito di registraSbom: registrati ora, già presenti (o saltati dal contratto), scartati dalla libreria. */
    public record Esito(int registrati, int giaPresenti, List<String> scartati, Optional<String> riferimentoProgetto) {
    }

    /**
     * Registra i componenti della SBOM in ordine topologico. Il progetto si registra solo se è presente
     * {@code fileSbomProgetto}, con hash SHA-256 e riferimento degli stessi byte archiviati (rf-06_05, rf-06_06).
     */
    public Esito registraSbom(DocumentoSbom sbom, Optional<byte[]> fileSbomProgetto) {
        List<String> scartati = new ArrayList<>();
        Map<String, List<String>> archi = new LinkedHashMap<>();
        for (String purl : sbom.purl()) {
            boolean progetto = sbom.progetto().filter(purl::equals).isPresent();
            if (progetto && fileSbomProgetto.isEmpty()) {
                continue;
            }
            if (Purl.snapshot(purl)) {
                avvisi.accept("Il componente " + purl + " è una versione SNAPSHOT e non viene registrato."
                        + " Azione: registrare solo versioni di rilascio");
                scartati.add(purl);
            } else if (!Purl.valido(purl)) {
                avvisi.accept("Il componente " + purl + " non ha un purl valido e non viene registrato."
                        + " Azione: correggere l'identificativo nella SBOM");
                scartati.add(purl);
            } else {
                archi.put(purl, sbom.dipendenzeDi(purl));
            }
        }
        // gli archi verso componenti scartati si tolgono, con avviso
        for (var voce : archi.entrySet()) {
            List<String> tenute = new ArrayList<>();
            for (String d : voce.getValue()) {
                if (archi.containsKey(d)) {
                    tenute.add(d);
                } else if (scartati.contains(d)) {
                    avvisi.accept("L'arco " + voce.getKey() + " → " + d + " non viene registrato perché la dipendenza"
                            + " è stata scartata. Azione: usare versioni di rilascio per le dipendenze");
                }
            }
            voce.setValue(tenute);
        }
        List<String> ordine = OrdinatoreTopologico.ordina(new ArrayList<>(archi.keySet()), archi);

        Optional<String> riferimento = Optional.empty();
        List<RichiestaRegistrazione> richieste = new ArrayList<>();
        for (String purl : ordine) {
            if (sbom.progetto().filter(purl::equals).isPresent()) {
                byte[] file = fileSbomProgetto.orElseThrow();
                riferimento = Optional.of(archivio.archivia(file));
                richieste.add(new RichiestaRegistrazione(purl, sbom.licenzaDi(purl), Optional.of(Impronta.sha256(file)),
                        riferimento, archi.get(purl)));
            } else {
                richieste.add(RichiestaRegistrazione.dipendenza(purl, sbom.licenzaDi(purl), archi.get(purl)));
            }
        }
        int registrati = 0;
        for (List<RichiestaRegistrazione> lotto : lotti(richieste)) {
            registrati += registro.registraBatch(lotto); // sequenziale: il client attende la ricevuta
        }
        return new Esito(registrati, richieste.size() - registrati, List.copyOf(scartati), riferimento);
    }

    /** Registrazione di un singolo componente: rifiuta un purl già presente (rf-06_02, rf-05_03). */
    public String registra(RichiestaRegistrazione richiesta) {
        String purl = Purl.canonico(richiesta.purl());
        List<String> dipendenze = richiesta.dipendenze().stream().map(Purl::canonico).toList();
        return registro.registra(new RichiestaRegistrazione(purl, richiesta.licenza(), richiesta.hashSbom(),
                richiesta.riferimentoSbom(), dipendenze));
    }

    /** Lotti sotto 15M di gas stimato e al massimo 50 componenti (§6.5). */
    static List<List<RichiestaRegistrazione>> lotti(List<RichiestaRegistrazione> richieste) {
        List<List<RichiestaRegistrazione>> lotti = new ArrayList<>();
        List<RichiestaRegistrazione> corrente = new ArrayList<>();
        long gas = 0;
        for (RichiestaRegistrazione r : richieste) {
            long stima = GAS_BASE + GAS_PER_DIPENDENZA * r.dipendenze().size();
            if (!corrente.isEmpty() && (gas + stima > GAS_MASSIMO_LOTTO || corrente.size() == MASSIMO_COMPONENTI_LOTTO)) {
                lotti.add(corrente);
                corrente = new ArrayList<>();
                gas = 0;
            }
            corrente.add(r);
            gas += stima;
        }
        if (!corrente.isEmpty()) {
            lotti.add(corrente);
        }
        return lotti;
    }
}
