package it.team34.begrape.plugin;

import it.team34.begrape.dominio.DocumentoSbom;
import it.team34.begrape.dominio.OrigineVulnerabilita;
import it.team34.begrape.dominio.Purl;
import it.team34.begrape.dominio.StatoSicurezza;
import it.team34.begrape.dominio.Vulnerabilita;
import it.team34.begrape.errori.BeGrapeException;
import it.team34.begrape.porte.ClientRegistro;
import it.team34.begrape.porte.Scanner;
import it.team34.begrape.servizi.ServizioInterrogazione;
import it.team34.begrape.servizi.ServizioRegistrazione;
import it.team34.begrape.servizi.ServizioSegnalazione;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Flusso del goal {@code verifica} (§7.3), indipendente da Maven: il Mojo costruisce SBOM e configurazione e
 * delega qui. Gli errori di registrazione e segnalazione diventano avvisi e non interrompono il flusso.
 */
public class FlussoVerifica {

    private final Configurazione config;
    private final Fabbrica fabbrica;
    private final Uscita uscita;

    public FlussoVerifica(Configurazione config, Fabbrica fabbrica, Uscita uscita) {
        this.config = config;
        this.fabbrica = fabbrica;
        this.uscita = uscita;
    }

    /** Esito: se {@code fallita} il Mojo lancia MojoFailureException con {@code riepilogo}. */
    public record Esito(boolean fallita, String riepilogo, List<RigaReport> righe, List<String> nonAnalizzati,
                        List<String> nonRegistrati, boolean progettoRegistrato) {
    }

    /** Errore che interrompe la build prima della decisione (registro irraggiungibile con fail attivo). */
    public static class Interruzione extends BeGrapeException {
        public Interruzione(BeGrapeException causa) {
            super(causa.causa(), causa.azioneCorrettiva(), causa);
        }
    }

    public Esito esegui(DocumentoSbom sbom, byte[] fileSbom) {
        List<String> purl = sbom.purl();

        // 4. registro
        ClientRegistro lettore = fabbrica.registro(Optional.empty());
        boolean registroDisponibile = lettore.disponibile();
        Map<String, StatoSicurezza> stati = Map.of();
        if (!registroDisponibile) {
            var e = new it.team34.begrape.errori.RegistroNonRaggiungibileException(config.urlNodo());
            if (config.falliSeRegistroIrraggiungibile()) {
                throw new Interruzione(new BeGrapeException(e.causa(), e.azioneCorrettiva()
                        + "; oppure impostare begrape.falliSeRegistroIrraggiungibile=false per proseguire con la sola scansione"));
            }
            uscita.avviso(e.getMessage() + ". Si prosegue con la sola scansione (begrape.falliSeRegistroIrraggiungibile=false)");
        } else {
            stati = new ServizioInterrogazione(lettore).statoSicurezza(purl);
        }

        // 5. scanner su tutta la SBOM, registrati e non
        Scanner scanner = fabbrica.scanner();
        List<Vulnerabilita> trovate = List.of();
        List<String> nonAnalizzati = List.of();
        String intestazione;
        if (scanner.disponibile()) {
            trovate = scanner.analizza(sbom);
            intestazione = "Grype " + scanner.versione() + ", base dati del " + scanner.dataBaseDati().orElse("(data non disponibile)");
        } else {
            nonAnalizzati = purl;
            intestazione = "Grype non disponibile (" + config.percorsoGrype() + "): si usano solo i dati del registro."
                    + " Azione: installare Grype ≥ 0.115.0 o indicarne il percorso con begrape.percorsoGrype";
            uscita.avviso(intestazione);
        }

        // 6. report
        List<RigaReport> righe = new ArrayList<>();
        for (Vulnerabilita v : trovate) {
            righe.add(new RigaReport(v.purl(), v.id(), v.gravita(), OrigineVulnerabilita.SCANNER, Optional.empty(), List.of(), false));
        }
        List<String> nonRegistrati = new ArrayList<>();
        for (var voce : stati.entrySet()) {
            StatoSicurezza s = voce.getValue();
            if (!s.registrato()) {
                nonRegistrati.add(voce.getKey());
            }
            for (StatoSicurezza.Voce v : s.voci()) {
                righe.add(new RigaReport(voce.getKey(), v.segnalazione().idVulnerabilita(), v.segnalazione().gravita(),
                        OrigineVulnerabilita.REGISTRO, Optional.of(v.origine()), v.percorso(), v.segnalazione().ritirata()));
            }
        }
        righe.sort(Comparator.comparing(RigaReport::gravita).reversed().thenComparing(RigaReport::componente));
        scriviReport(intestazione, righe, nonAnalizzati, nonRegistrati, registroDisponibile);

        // 7. decisione
        List<RigaReport> oltre = righe.stream().filter(r -> r.superaSoglia(config.soglia())).toList();
        boolean fallisce = !oltre.isEmpty();

        // 8. dipendenze (anche se la build fallirà: servono alle segnalazioni, rf-06_12)
        Optional<ClientRegistro> registrante = registroDisponibile ? config.chiaveRegistrante().map(k -> fabbrica.registro(Optional.of(k))) : Optional.empty();
        registrante.ifPresent(r -> tenta("Registrazione delle dipendenze", () -> {
            var esito = servizioRegistrazione(r).registraSbom(sbom, Optional.empty());
            uscita.info("BeGrape: dipendenze registrate " + esito.registrati() + ", già presenti " + esito.giaPresenti());
        }));

        // 9. segnalazioni delle vulnerabilità trovate da Grype (rf-08_08)
        if (registroDisponibile && config.chiaveSegnalatore().isPresent()) {
            segnala(lettore, fabbrica.registro(config.chiaveSegnalatore()), trovate);
        }

        // 10. progetto: solo se la build non fallisce e la versione non è SNAPSHOT (rf-06_12)
        boolean progettoRegistrato = false;
        Optional<String> progetto = sbom.progetto();
        if (!fallisce && registrante.isPresent() && progetto.isPresent()) {
            if (Purl.snapshot(progetto.get())) {
                uscita.info("BeGrape: " + progetto.get() + " è una SNAPSHOT e non viene registrato");
            } else {
                progettoRegistrato = registraProgetto(registrante.get(), sbom, fileSbom);
            }
        } else if (fallisce && registrante.isPresent()) {
            uscita.info("BeGrape: la build fallisce, il progetto non viene registrato (rf-06_12)");
        }

        String riepilogo = fallisce
                ? oltre.size() + " vulnerabilità con gravità ≥ " + config.soglia().testo() + ": " + oltre.stream()
                .map(r -> r.id() + " su " + r.componente()).distinct().limit(10).toList()
                + ". Azione: aggiornare i componenti indicati nel report o, se accettato, alzare begrape.soglia"
                : "nessuna vulnerabilità con gravità ≥ " + config.soglia().testo();
        return new Esito(fallisce, riepilogo, righe, nonAnalizzati, nonRegistrati, progettoRegistrato);
    }

    private ServizioRegistrazione servizioRegistrazione(ClientRegistro r) {
        return new ServizioRegistrazione(r, fabbrica.archivio(), uscita::avviso);
    }

    private boolean registraProgetto(ClientRegistro registrante, DocumentoSbom sbom, byte[] file) {
        try {
            var esito = servizioRegistrazione(registrante).registraSbom(sbom, Optional.of(file));
            uscita.info("BeGrape: progetto " + sbom.progetto().orElseThrow()
                    + (esito.registrati() > 0 ? " registrato con SBOM " + esito.riferimentoProgetto().orElse("")
                    : " già presente nel registro (hash non modificabile, rf-11_03)"));
            return esito.registrati() > 0;
        } catch (it.team34.begrape.errori.ArchivioNonRaggiungibileException e) {
            if (config.falliSeRegistroIrraggiungibile()) {
                throw new Interruzione(e);
            }
            uscita.avviso("Registrazione del progetto non riuscita: " + e.getMessage());
            return false;
        } catch (BeGrapeException e) {
            uscita.avviso("Registrazione del progetto non riuscita: " + e.getMessage());
            return false;
        }
    }

    private void segnala(ClientRegistro lettore, ClientRegistro segnalatore, List<Vulnerabilita> trovate) {
        var servizio = new ServizioSegnalazione(segnalatore);
        Set<String> fatte = new LinkedHashSet<>();
        for (Vulnerabilita v : trovate) {
            if (!v.gravita().segnalabile() || Purl.snapshot(v.purl()) || !Purl.valido(v.purl())) {
                continue;
            }
            tenta("Segnalazione di " + v.id() + " su " + v.purl(), () -> {
                if (lettore.componente(Purl.canonico(v.purl())).isPresent() && !servizio.segnalataAttiva(v.purl(), v.id())) {
                    servizio.segnala(v.purl(), v.id(), v.gravita());
                    fatte.add(v.id() + " su " + v.purl());
                }
            });
        }
        if (!fatte.isEmpty()) {
            uscita.info("BeGrape: segnalate al registro " + fatte.size() + " vulnerabilità");
        }
    }

    private void tenta(String operazione, Runnable azione) {
        try {
            azione.run();
        } catch (BeGrapeException e) {
            uscita.avviso(operazione + " non riuscita: " + e.getMessage());
        }
    }

    private void scriviReport(String intestazione, List<RigaReport> righe, List<String> nonAnalizzati,
                              List<String> nonRegistrati, boolean registroDisponibile) {
        uscita.info("------------------------------------------------------------------------");
        uscita.info("BeGrape - report di sicurezza (soglia " + config.soglia().testo() + ")");
        uscita.info("Scanner: " + intestazione);
        uscita.info("Registro: " + (registroDisponibile ? config.urlNodo() + " " + config.indirizzoRegistro() : "non raggiungibile"));
        uscita.info("Vulnerabilità (" + righe.size() + "):");
        if (righe.isEmpty()) {
            uscita.info("  nessuna");
        }
        for (RigaReport r : righe) {
            String t = "  " + r.testo();
            if (r.superaSoglia(config.soglia())) {
                uscita.avviso(t);
            } else {
                uscita.info(t);
            }
        }
        if (!nonAnalizzati.isEmpty()) {
            uscita.info("Componenti non analizzati dallo scanner (" + nonAnalizzati.size() + "):");
            nonAnalizzati.forEach(p -> uscita.info("  " + p));
        }
        if (!nonRegistrati.isEmpty()) {
            uscita.info("Componenti non registrati nel registro (" + nonRegistrati.size() + "):");
            nonRegistrati.forEach(p -> uscita.info("  " + p));
        }
        uscita.info("------------------------------------------------------------------------");
    }
}
