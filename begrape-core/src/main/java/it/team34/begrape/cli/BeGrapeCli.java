package it.team34.begrape.cli;

import it.team34.begrape.BeGrape;
import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.InvalidIdentifierException;
import it.team34.begrape.errors.InvalidPurlException;
import it.team34.begrape.interfaces.SbomArchive;
import it.team34.begrape.service.ReportingService;
import it.team34.begrape.types.IntegrityOutcome;
import it.team34.begrape.types.IntegrityResult;
import it.team34.begrape.types.Purl;
import it.team34.begrape.types.SecurityStatus;
import it.team34.begrape.types.Severity;

import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Riga di comando sulla facciata, per script e demo:
 * <pre>
 * status &lt;purl&gt; | verify &lt;purl&gt; | report &lt;purl&gt; &lt;id&gt; &lt;severity&gt; | withdraw &lt;purl&gt; &lt;id&gt;
 * </pre>
 * Configurazione da {@code BEGRAPE_NODE_URL}, {@code BEGRAPE_REGISTRY_ADDRESS} e {@code BEGRAPE_IPFS_URL} (solo verify);
 * la chiave, solo per report e withdraw, da {@code BEGRAPE_REPORTER_KEY} e mai da argomento: finirebbe nella
 * cronologia della shell. I risultati vanno su stdout, gli errori su stderr.
 */
public final class BeGrapeCli {

    /** Comando eseguito. Vale anche per un esito negativo di status o verify, che si legge dalla prima parola di stdout. */
    static final int OK = 0;
    /** Comando non eseguito: configurazione, credenziali, registro o rifiuto dell'operazione. */
    static final int FAILURE = 1;
    /** Argomenti errati (EX_USAGE, come in docker/run.sh): nessun accesso alla rete. */
    static final int USAGE = 64;

    private static final Duration ARCHIVE_TIMEOUT = Duration.ofSeconds(30);

    /** URL http o https; i gruppi 1 e 2 sono schema, host e porta: utente, percorso e query possono contenere credenziali. */
    private static final Pattern HTTP_URL = Pattern.compile(
            "(?i)(https?://)(?:[^/?#@\\s]*@)?((?:[^/?#@:\\s]+|\\[[0-9a-f:.]+])(?::\\d{1,5})?)(?:[/?#]\\S*)?");
    /** Caratteri di controllo, di formato e separatori di riga. */
    private static final Pattern CONTROL = Pattern.compile("[\\p{Cc}\\p{Cf}\\p{Zl}\\p{Zp}]+");

    private BeGrapeCli() {
    }

    public static void main(String[] args) {
        System.exit(run(args, System.getenv(), utf8(System.out), utf8(System.err)));
    }

    /** Senza questo, con il locale POSIX dei container le lettere accentate e le frecce diventerebbero "?". */
    private static PrintStream utf8(PrintStream stream) {
        return new PrintStream(stream, true, StandardCharsets.UTF_8);
    }

    /** Esegue un comando senza terminare la JVM; restituisce il codice di uscita. */
    public static int run(String[] args, Map<String, String> env, PrintStream out, PrintStream err) {
        return run(args, env, out, err, BeGrape.Builder::build);
    }

    /** Come sopra; {@code factory} costruisce la facciata dal builder già configurato (nei test, con registro fittizio). */
    static int run(String[] args, Map<String, String> env, PrintStream out, PrintStream err,
                   Function<BeGrape.Builder, BeGrape> factory) {
        Request request;
        try {
            request = parse(args);
        } catch (BeGrapeException e) {
            print(err, e.getMessage());
            return USAGE;
        }
        try (BeGrape beGrape = factory.apply(configure(request, env))) {
            execute(request, beGrape, env, out);
            return OK;
        } catch (BeGrapeException e) {
            print(err, hideUrlCredentials(e.getMessage(), env));
        } catch (RuntimeException e) {
            // il messaggio originale è omesso: non è scritto per l'utente e potrebbe contenere valori riservati
            print(err, "Errore imprevisto (" + e.getClass().getSimpleName() + "). Azione: controllare le variabili "
                    + "BEGRAPE_* e che il nodo sia Anvil con il registro BeGrapeLedger, poi riprovare");
        }
        return FAILURE;
    }

    // --- argomenti: gli errori non ne riportano il valore, che potrebbe essere una chiave scritta al posto sbagliato ---

    /** Argomenti già controllati, in forma canonica; {@code id} e {@code severity} sono null dove il comando non li prevede. */
    private record Request(String command, String purl, String id, Severity severity) {
        boolean writes() {
            return id != null;
        }
    }

    private static String syntax(String command) {
        return switch (command) {
            case "status" -> "status <purl>";
            case "verify" -> "verify <purl>";
            case "report" -> "report <purl> <id> <severity>";
            case "withdraw" -> "withdraw <purl> <id>";
            case null, default -> throw new BeGrapeException(
                    command == null || command.isBlank() ? "Nessun comando indicato" : "Comando sconosciuto",
                    "usare status <purl> | verify <purl> | report <purl> <id> <severity> | withdraw <purl> <id>");
        };
    }

    private static Request parse(String[] args) {
        String command = args == null || args.length == 0 ? null : args[0];
        String syntax = syntax(command);
        if (args.length != syntax.split(" ").length) {
            throw new BeGrapeException("Numero di argomenti errato per il comando " + command, "usare " + syntax);
        }
        return new Request(command, purl(args[1]), args.length > 2 ? id(args[2]) : null,
                args.length > 3 ? severity(args[3]) : null);
    }

    private static String purl(String text) {
        try {
            return Purl.canonicalize(text);
        } catch (InvalidPurlException e) {
            throw new BeGrapeException("Il purl indicato non è valido", e.correctiveAction());
        }
    }

    private static String id(String text) {
        try {
            return ReportingService.normalizeId(text);
        } catch (InvalidIdentifierException e) {
            throw new BeGrapeException("L'identificativo di vulnerabilità indicato non è valido",
                    "usare da 1 a 32 caratteri ASCII senza spazi interni, per esempio CVE-2021-44228");
        }
    }

    private static Severity severity(String text) {
        Severity severity = Severity.from(text);
        if (!severity.isReportable()) {
            throw new BeGrapeException("La gravità indicata non è ammessa", "usare low, medium, high o critical");
        }
        return severity;
    }

    // --- configurazione ---

    /** Imposta nel builder solo i valori indicati: per gli altri valgono i predefiniti della facciata. */
    private static BeGrape.Builder configure(Request request, Map<String, String> env) {
        BeGrape.Builder builder = BeGrape.builder();
        setting(env, "BEGRAPE_NODE_URL").ifPresent(url -> {
            if (!HTTP_URL.matcher(url).matches()) {
                throw invalidUrl("BEGRAPE_NODE_URL", BeGrape.NODE_URL);
            }
            builder.nodeUrl(url);
        });
        setting(env, "BEGRAPE_REGISTRY_ADDRESS").ifPresent(builder::registryAddress);
        if (request.command().equals("verify")) {
            setting(env, "BEGRAPE_IPFS_URL").map(BeGrapeCli::archive).ifPresent(builder::archive);
        }
        if (request.writes()) {
            builder.credentials(Optional.of(setting(env, "BEGRAPE_REPORTER_KEY").orElseThrow(() -> new BeGrapeException(
                    "Il comando " + request.command() + " richiede la chiave del segnalatore",
                    "impostare la variabile d'ambiente BEGRAPE_REPORTER_KEY"))));
        }
        return builder;
    }

    /** Una variabile vuota vale come assente: Docker Compose può passarla così. */
    private static Optional<String> setting(Map<String, String> env, String name) {
        return Optional.ofNullable(env.get(name)).map(String::trim).filter(value -> !value.isEmpty());
    }

    /**
     * L'archivio dipende solo dalla configurazione, non dal riferimento registrato: quello lo sceglie chi registra il
     * componente, e seguirlo farebbe aprire file di questo computer senza che l'utente l'abbia chiesto.
     */
    private static SbomArchive archive(String url) {
        if (url.startsWith("file:") || HTTP_URL.matcher(url).matches()) {
            try {
                return BeGrape.archiveFrom(url, ARCHIVE_TIMEOUT);
            } catch (IllegalArgumentException e) {
                // stesso errore di un URL di altro tipo
            }
        }
        throw invalidUrl("BEGRAPE_IPFS_URL", BeGrape.IPFS_URL + " oppure file:///percorso/archivio");
    }

    /** Il valore non compare: potrebbe essere una chiave scambiata di posto. */
    private static BeGrapeException invalidUrl(String name, String example) {
        return new BeGrapeException(name + " non contiene un URL valido", "indicare l'URL completo, per esempio " + example);
    }

    /** Riduce a schema, host e porta gli URL configurati che la libreria riporta nei suoi messaggi. */
    private static String hideUrlCredentials(String text, Map<String, String> env) {
        String result = text;
        for (String name : List.of("BEGRAPE_NODE_URL", "BEGRAPE_IPFS_URL")) {
            Matcher url = HTTP_URL.matcher(setting(env, name).orElse(""));
            if (url.matches()) {
                result = result.replace(url.group(), url.group(1) + url.group(2));
            }
        }
        return result;
    }

    // --- comandi ---

    private static void execute(Request request, BeGrape beGrape, Map<String, String> env, PrintStream out) {
        String purl = request.purl();
        switch (request.command()) {
            case "status" -> printStatus(beGrape.securityStatus(purl), out);
            case "verify" -> {
                IntegrityResult result = beGrape.verifyIntegrity(purl);
                print(out, text(result.outcome()) + " " + hideUrlCredentials(result.reason(), env));
            }
            case "report" -> {
                beGrape.report(purl, request.id(), request.severity());
                print(out, "SEGNALATA " + request.id() + " su " + purl);
            }
            default -> {
                beGrape.withdraw(purl, request.id());
                print(out, "RITIRATA " + request.id() + " su " + purl);
            }
        }
    }

    // l'output è per l'utente e resta in italiano (glossario): non si stampa il nome dell'enum

    private static String text(SecurityStatus.Status status) {
        return switch (status) {
            case NOT_REGISTERED -> "NON_REGISTRATO";
            case CLEAN -> "INTEGRO";
            case AFFECTED -> "COLPITO";
            case VULNERABLE -> "VULNERABILE";
        };
    }

    private static String text(IntegrityOutcome outcome) {
        return switch (outcome) {
            case COMPLIANT -> "CONFORME";
            case NOT_COMPLIANT -> "NON_CONFORME";
            case NOT_VERIFIABLE -> "NON_VERIFICABILE";
        };
    }

    private static void printStatus(SecurityStatus status, PrintStream out) {
        print(out, text(status.status()) + status.effectiveSeverity().map(s -> " " + s.text()).orElse(""));
        for (SecurityStatus.Entry entry : status.entries()) {
            print(out, "  " + entry.report().vulnerabilityId() + " " + entry.report().severity().text()
                    + (entry.path().size() == 1 ? " diretta" : " ereditata") + " da " + entry.origin()
                    + " percorso: " + String.join(" → ", entry.path())
                    + (entry.report().withdrawn() ? " (ritirata)" : ""));
        }
    }

    /** Stampa una sola riga: i testi del registro e dell'archivio non possono aggiungerne altre né comandare il terminale. */
    private static void print(PrintStream stream, String text) {
        stream.println(CONTROL.matcher(text).replaceAll(" "));
    }
}
