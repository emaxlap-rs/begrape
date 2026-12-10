package it.poliba.begrape.cli;

import it.poliba.begrape.BeGrape;
import it.poliba.begrape.dominio.Gravita;
import it.poliba.begrape.dominio.RisultatoVerifica;
import it.poliba.begrape.dominio.StatoSicurezza;
import it.poliba.begrape.errori.BeGrapeException;

import java.io.PrintStream;
import java.time.Duration;
import java.util.Map;
import java.util.Optional;

/**
 * Piccola riga di comando sulla facciata (demo e script):
 * <pre>
 * stato &lt;purl&gt; | verifica &lt;purl&gt; | segnala &lt;purl&gt; &lt;id&gt; &lt;gravità&gt; | ritira &lt;purl&gt; &lt;id&gt;
 * </pre>
 * Configurazione da BEGRAPE_URL_NODO, BEGRAPE_INDIRIZZO_REGISTRO, BEGRAPE_URL_IPFS; la chiave (solo per segnala e
 * ritira) da BEGRAPE_CHIAVE_SEGNALATORE, mai da argomento: non finisce nella cronologia della shell.
 */
public final class StrumentoBeGrape {

    private StrumentoBeGrape() {
    }

    public static void main(String[] args) {
        System.exit(esegui(args, System.getenv(), System.out, System.err));
    }

    public static int esegui(String[] args, Map<String, String> env, PrintStream out, PrintStream err) {
        if (args.length < 2) {
            err.println("Uso: stato <purl> | verifica <purl> | segnala <purl> <id> <gravità> | ritira <purl> <id>");
            return 64;
        }
        String comando = args[0];
        String purl = args[1];
        boolean scrive = comando.equals("segnala") || comando.equals("ritira");
        Optional<String> chiave = scrive ? Optional.ofNullable(env.get("BEGRAPE_CHIAVE_SEGNALATORE")) : Optional.empty();
        var builder = BeGrape.builder()
                .urlNodo(env.getOrDefault("BEGRAPE_URL_NODO", BeGrape.URL_NODO))
                .indirizzoRegistro(env.getOrDefault("BEGRAPE_INDIRIZZO_REGISTRO", BeGrape.INDIRIZZO_REGISTRO))
                .credenziali(chiave);
        String urlIpfs = env.getOrDefault("BEGRAPE_URL_IPFS", BeGrape.URL_IPFS);
        try (BeGrape bg = builder.archivio(BeGrape.archivioDa(urlIpfs, Duration.ofSeconds(30))).build()) {
            switch (comando) {
                case "stato" -> {
                    StatoSicurezza s = bg.statoSicurezza(purl);
                    out.println(s.stato() + s.gravitaEfficace().map(g -> " " + g.testo()).orElse(""));
                    for (var v : s.voci()) {
                        out.println("  " + v.segnalazione().idVulnerabilita() + " " + v.segnalazione().gravita().testo()
                                + " da " + v.origine() + (v.segnalazione().ritirata() ? " (ritirata)" : "")
                                + " percorso: " + String.join(" → ", v.percorso()));
                    }
                }
                case "verifica" -> {
                    // l'archivio si sceglie dal riferimento registrato: file:// o ipfs://
                    String rif = bg.componente(purl).flatMap(c -> c.riferimentoSbom()).orElse("");
                    RisultatoVerifica r;
                    if (rif.startsWith("file:")) {
                        try (BeGrape locale = builder.archivio(BeGrape.archivioDa("file:/", Duration.ofSeconds(30))).build()) {
                            r = locale.verificaIntegrita(purl);
                        }
                    } else {
                        r = bg.verificaIntegrita(purl);
                    }
                    out.println(r.esito() + " " + r.motivo());
                }
                case "segnala" -> {
                    if (args.length < 4) {
                        err.println("Uso: segnala <purl> <id> <gravità>");
                        return 64;
                    }
                    bg.segnala(purl, args[2], Gravita.da(args[3]));
                    out.println("SEGNALATA " + args[2].trim().toUpperCase() + " su " + purl);
                }
                case "ritira" -> {
                    if (args.length < 3) {
                        err.println("Uso: ritira <purl> <id>");
                        return 64;
                    }
                    bg.ritira(purl, args[2]);
                    out.println("RITIRATA " + args[2].trim().toUpperCase() + " su " + purl);
                }
                default -> {
                    err.println("Comando sconosciuto: " + comando + ". Azione: usare stato, verifica, segnala o ritira");
                    return 64;
                }
            }
            return 0;
        } catch (BeGrapeException e) {
            err.println("BeGrape: " + e.getMessage());
            return 1;
        }
    }
}
