package it.team34.begrape.servizi;

import it.team34.begrape.dominio.DocumentoSbom;
import it.team34.begrape.dominio.Purl;
import it.team34.begrape.dominio.Vulnerabilita;
import it.team34.begrape.errori.BeGrapeException;
import it.team34.begrape.porte.ClientRegistro;
import it.team34.begrape.porte.Scanner;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

/** Riscansione dei componenti registrati e segnalazione delle nuove vulnerabilità (rf-14_01). */
public class ServizioRiscansione {

    private final ClientRegistro registro;
    private final Scanner scanner;
    private final ServizioSegnalazione segnalazione;
    private final Consumer<String> avvisi;

    public ServizioRiscansione(ClientRegistro registro, Scanner scanner, Consumer<String> avvisi) {
        this.registro = registro;
        this.scanner = scanner;
        this.segnalazione = new ServizioSegnalazione(registro);
        this.avvisi = avvisi;
    }

    public record Riepilogo(int componenti, int nuoveSegnalazioni, int giaPresenti, int ignorate, int errori) {
    }

    public Riepilogo esegui() {
        if (!scanner.disponibile()) {
            throw new BeGrapeException("Lo scanner non è disponibile",
                    "installare Grype ≥ 0.115.0 o indicarne il percorso con begrape.percorsoGrype / BEGRAPE_PERCORSO_GRYPE");
        }
        Map<String, String> licenze = new LinkedHashMap<>();
        long n = registro.numeroComponenti();
        for (long i = 0; i < n; i++) {
            licenze.put(registro.purlAllIndice(i), "NOASSERTION");
        }
        List<Vulnerabilita> trovate = scanner.analizza(new DocumentoSbom(Optional.empty(), licenze, Map.of()));
        int nuove = 0;
        int presenti = 0;
        int ignorate = 0;
        int errori = 0;
        for (Vulnerabilita v : trovate) {
            String purl = Purl.valido(v.purl()) ? Purl.canonico(v.purl()) : v.purl();
            if (!v.gravita().segnalabile() || !licenze.containsKey(purl)) {
                ignorate++;
            } else {
                try {
                    if (registro.segnalataAttiva(purl, ServizioSegnalazione.normalizzaId(v.id()))) {
                        presenti++;
                    } else {
                        segnalazione.segnala(purl, v.id(), v.gravita());
                        nuove++;
                    }
                } catch (BeGrapeException e) {
                    avvisi.accept("Segnalazione di " + v.id() + " su " + purl + " non riuscita: " + e.getMessage());
                    errori++;
                }
            }
        }
        return new Riepilogo((int) n, nuove, presenti, ignorate, errori);
    }
}
