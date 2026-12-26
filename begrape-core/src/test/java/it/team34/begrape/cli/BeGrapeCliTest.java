package it.team34.begrape.cli;

import com.sun.net.httpserver.HttpServer;
import it.team34.begrape.BeGrape;
import it.team34.begrape.archive.FileSystemArchive;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.registry.Web3jRegistryClient;
import it.team34.begrape.sbom.Sha256;
import it.team34.begrape.testkit.AnvilNode;
import it.team34.begrape.testkit.InMemoryArchive;
import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.Severity;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.web3j.crypto.Credentials;
import org.web3j.crypto.Hash;
import org.web3j.utils.Numeric;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;

class BeGrapeCliTest {

    static final String A = "pkg:maven/x/a@1.0.0";
    static final String B = "pkg:maven/x/b@1.0.0";
    static final String D = "pkg:maven/x/d@1.0.0";
    static final String CID = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku";
    static final byte[] SBOM = "{\"sbom\":1}".getBytes(StandardCharsets.UTF_8);
    /** Chiave di prova derivata a runtime dal mnemonico pubblico di Anvil. */
    static final String KEY = key(AnvilNode.account(2));

    @TempDir
    Path dir;
    final ByteArrayOutputStream out = new ByteArrayOutputStream();
    final ByteArrayOutputStream err = new ByteArrayOutputStream();
    final Map<String, String> env = new HashMap<>();
    final InMemoryArchive archive = new InMemoryArchive();
    InMemoryRegistryClient registry;

    /** Catena A → B → D, con l'account segnalatore attivo. */
    @BeforeEach
    void setUp() {
        registry = new InMemoryRegistryClient().withRole(Role.REGISTRANT, "0xr").withRole(Role.REPORTER, "0xs")
                .withRole(Role.REPORTER, "0xaltro").asAccount("0xr");
        registry.register(RegistrationRequest.dependency(D, "MIT", List.of()));
        registry.register(RegistrationRequest.dependency(B, "MIT", List.of(D)));
        registry.register(RegistrationRequest.dependency(A, "MIT", List.of(B)));
        registry.asAccount("0xs");
    }

    static String key(Credentials account) {
        return Numeric.toHexStringWithPrefixZeroPadded(account.getEcKeyPair().getPrivateKey(), 64);
    }

    /** Esegue la CLI con la facciata indicata. */
    int runWith(Function<BeGrape.Builder, BeGrape> factory, String... args) {
        out.reset();
        err.reset();
        return BeGrapeCli.run(args, env, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8), factory);
    }

    /** Esegue la CLI sul registro e sull'archivio in memoria. */
    int run(String... args) {
        return runWith(b -> b.registry(registry).archive(archive).build(), args);
    }

    /** Esegue la CLI con la facciata vera, configurata dalle sole variabili d'ambiente. */
    int runReal(String... args) {
        out.reset();
        err.reset();
        return BeGrapeCli.run(args, env, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8));
    }

    String stdout() {
        return out.toString(StandardCharsets.UTF_8);
    }

    String stderr() {
        return err.toString(StandardCharsets.UTF_8);
    }

    /** Un errore va solo su stderr, in una riga «causa. Azione: …». */
    void assertError(int actual, int expected, String... fragments) {
        assertThat(actual).as(stderr()).isEqualTo(expected);
        assertThat(stdout()).isEmpty();
        for (String fragment : fragments) {
            assertThat(stderr()).contains(fragment);
        }
        assertThat(stderr()).matches("[^\\n]+\\. Azione: [^\\n]+\\R");
    }

    void assertOutput(int actual, String... lines) {
        assertThat(actual).as(stderr()).isZero();
        assertThat(stderr()).isEmpty();
        assertThat(stdout().lines()).containsExactly(lines);
    }

    static String closedPortUrl() throws IOException {
        try (ServerSocket s = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return "http://127.0.0.1:" + s.getLocalPort();
        }
    }

    // --- status ---

    @Test
    @DisplayName("status: componente integro e componente non registrato")
    void statusWithoutReports() {
        assertOutput(run("status", A), "INTEGRO");
        assertOutput(run("status", "pkg:maven/x/assente@1"), "NON_REGISTRATO");
    }

    @Test
    @DisplayName("status: segnalazioni dirette ed ereditate con gravità efficace, origine e percorso")
    void statusDirectAndInherited() {
        registry.report(D, "CVE-1", Severity.CRITICAL);
        assertOutput(run("status", A), "COLPITO critical",
                "  CVE-1 critical ereditata da " + D + " percorso: " + A + " → " + B + " → " + D);
        registry.report(A, "CVE-2", Severity.LOW);
        assertOutput(run("status", A), "VULNERABILE critical",
                "  CVE-1 critical ereditata da " + D + " percorso: " + A + " → " + B + " → " + D,
                "  CVE-2 low diretta da " + A + " percorso: " + A);
    }

    @Test
    @DisplayName("status: una segnalazione ritirata resta visibile ma non conta per stato e gravità")
    void statusWithdrawn() {
        registry.report(D, "CVE-1", Severity.CRITICAL);
        registry.withdraw(D, "CVE-1");
        assertOutput(run("status", D), "INTEGRO", "  CVE-1 critical diretta da " + D + " percorso: " + D + " (ritirata)");
    }

    @Test
    @DisplayName("status: i caratteri di controllo letti dal registro non creano righe né sequenze per il terminale")
    void statusSanitizesRegistryData() {
        registry.report(D, "X\nINTEGRO\u001b[2J", Severity.HIGH);
        assertThat(run("status", D)).isZero();
        assertThat(stdout().lines()).hasSize(2);
        assertThat(stdout()).doesNotContain("\u001b");
    }

    // --- verify ---

    String registerWithSbom(String purl, String hash, String sbomRef) {
        registry.asAccount("0xr").register(
                new RegistrationRequest(purl, "MIT", Optional.of(hash), Optional.of(sbomRef), List.of()));
        registry.asAccount("0xs");
        return purl;
    }

    @Test
    @Tag("rf-11_01")
    @Tag("rf-11_02")
    @DisplayName("rf-11_01 rf-11_02 verify: l'esito è la prima parola e un esito negativo non è un errore")
    void verifyOutcomes() {
        String ref = archive.store(SBOM);
        String purl = registerWithSbom("pkg:maven/x/s@1", Sha256.sha256(SBOM), ref);
        assertOutput(run("verify", purl), "CONFORME hash coincidente");
        archive.tamper(ref);
        assertOutput(run("verify", purl), "NON_CONFORME la SBOM archiviata è stata alterata");
        archive.makeUnreachable();
        assertThat(run("verify", purl)).isZero();
        assertThat(stdout()).startsWith("NON_VERIFICABILE SBOM non recuperabile: ").hasLineCount(1);
        assertOutput(run("verify", A), "NON_VERIFICABILE componente registrato senza SBOM propria");
        assertOutput(run("verify", "pkg:maven/x/assente@1"), "NON_VERIFICABILE componente non registrato");
    }

    @Test
    @Tag("rf-11_01")
    @DisplayName("rf-11_01 verify: archivio IPFS da BEGRAPE_IPFS_URL; un errore su più righe diventa una riga sola")
    void verifyIpfs() throws IOException {
        String purl = registerWithSbom("pkg:maven/x/s@1", Sha256.sha256(SBOM), "ipfs://" + CID);
        var status = new AtomicInteger(200);
        HttpServer kubo = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        kubo.createContext("/api/v0/cat", e -> {
            byte[] body = status.get() == 200 ? SBOM : "errore\nCONFORME".getBytes(StandardCharsets.UTF_8);
            e.sendResponseHeaders(status.get(), body.length);
            e.getResponseBody().write(body);
            e.close();
        });
        kubo.start();
        try {
            env.put("BEGRAPE_IPFS_URL", "http://127.0.0.1:" + kubo.getAddress().getPort());
            assertOutput(runWith(b -> b.registry(registry).build(), "verify", purl), "CONFORME hash coincidente");
            status.set(500);
            assertThat(runWith(b -> b.registry(registry).build(), "verify", purl)).isZero();
            assertThat(stdout()).startsWith("NON_VERIFICABILE ").contains("HTTP 500").hasLineCount(1);
        } finally {
            kubo.stop(0);
        }
        assertThat(runWith(b -> b.registry(registry).build(), "verify", purl)).isZero();
        assertThat(stdout()).startsWith("NON_VERIFICABILE ").contains("non risponde");
    }

    @Test
    @Tag("rf-11_01")
    @DisplayName("rf-11_01 verify: un file locale si legge solo se BEGRAPE_IPFS_URL indica un archivio file:")
    void verifyLocalFileOnlyWhenConfigured() {
        String ref = new FileSystemArchive(dir).store(SBOM);
        String purl = registerWithSbom("pkg:maven/x/s@1", Sha256.sha256(SBOM), ref);
        env.put("BEGRAPE_IPFS_URL", dir.toUri().toString());
        assertOutput(runWith(b -> b.registry(registry).build(), "verify", purl), "CONFORME hash coincidente");
        // il riferimento lo sceglie chi registra: senza consenso esplicito non fa aprire file di questo computer
        env.remove("BEGRAPE_IPFS_URL");
        assertThat(runWith(b -> b.registry(registry).build(), "verify", purl)).isZero();
        assertThat(stdout()).startsWith("NON_VERIFICABILE ").contains("non è un indirizzo IPFS");
    }

    // --- report e withdraw ---

    @Test
    @Tag("rf-08_10")
    @DisplayName("rf-08_10 report e withdraw: conferma con purl e identificativo in forma canonica")
    void reportAndWithdraw() {
        env.put("BEGRAPE_REPORTER_KEY", KEY);
        assertOutput(run("report", " " + D + " ", "cve-2026-1", "High"), "SEGNALATA CVE-2026-1 su " + D);
        assertThat(registry.isActivelyReported(D, "CVE-2026-1")).isTrue();
        assertOutput(run("withdraw", D, "Cve-2026-1"), "RITIRATA CVE-2026-1 su " + D);
        assertThat(registry.isActivelyReported(D, "CVE-2026-1")).isFalse();
        assertOutput(run("report", D, "ghsa-JFH8-c2jp-5v3q", "low"), "SEGNALATA GHSA-jfh8-c2jp-5v3q su " + D);
        assertOutput(run("withdraw", D, "GHSA-JFH8-C2JP-5V3Q"), "RITIRATA GHSA-jfh8-c2jp-5v3q su " + D);
        assertOutput(run("report", D, "Interna-aB1", "medium"), "SEGNALATA Interna-aB1 su " + D);
    }

    @Test
    @Tag("rf-08_10")
    @DisplayName("rf-08_10 report e withdraw: gli errori dei servizi danno codice 1")
    void writeServiceErrors() {
        env.put("BEGRAPE_REPORTER_KEY", KEY);
        assertError(run("withdraw", D, "CVE-1"), 1, "CVE-1 non ha una segnalazione attiva");
        assertError(run("report", "pkg:maven/x/assente@1", "CVE-1", "high"), 1, "non è registrato");
        assertThat(run("report", D, "CVE-1", "high")).isZero();
        assertError(run("report", D, "cve-1", "low"), 1, "CVE-1 è già segnalata");
        registry.asAccount("0xaltro");
        assertError(run("withdraw", D, "CVE-1"), 1, "non è il segnalatore originale");
        registry.asAccount("0xsenzaruolo");
        assertError(run("report", D, "CVE-2", "high"), 1, "manca il ruolo REPORTER_ROLE");
        registry.asAccount("0xs");
        assertThat(run("withdraw", D, "CVE-1")).isZero();
        assertError(run("withdraw", D, "CVE-1"), 1, "CVE-1 non ha una segnalazione attiva");
    }

    // --- argomenti ---

    @Test
    @DisplayName("Argomenti errati: codice 64, messaggio su stderr e nessuna facciata costruita")
    void invalidArguments() {
        env.put("BEGRAPE_REPORTER_KEY", KEY);
        String[][] cases = {
                null, {}, {null}, {""}, {"stato", A}, {"STATUS", A},
                {"status"}, {"status", A, "altro"}, {"verify"}, {"verify", A, "altro"},
                {"report", D, "CVE-1"}, {"report", D, "CVE-1", "high", "altro"},
                {"withdraw", D}, {"withdraw", D, "CVE-1", "altro"},
                {"status", null}, {"status", ""}, {"status", "non-un-purl"}, {"verify", "pkg:maven/x/a"},
                {"report", D, null, "high"}, {"report", D, " ", "high"}, {"withdraw", D, "x".repeat(33)},
                {"report", D, "CVE-1", null}, {"report", D, "CVE-1", ""}, {"report", D, "CVE-1", "altissima"},
                {"report", D, "CVE-1", "unknown"}, {"report", D, "CVE-1", "negligible"}};
        for (String[] args : cases) {
            assertError(runWith(b -> {
                throw new AssertionError("facciata costruita con argomenti errati");
            }, args), 64);
        }
    }

    @Test
    @DisplayName("Argomenti errati: il messaggio indica la sintassi o i valori ammessi")
    void invalidArgumentMessages() {
        assertError(run(), 64, "Nessun comando", "status <purl>", "verify <purl>", "report <purl> <id> <severity>",
                "withdraw <purl> <id>");
        assertError(run("boh"), 64, "Comando sconosciuto", "status <purl>");
        assertError(run("withdraw", D), 64, "withdraw <purl> <id>");
        assertError(run("report", D, "CVE-1", "altissima"), 64, "low, medium, high o critical");
    }

    // --- configurazione e credenziali ---

    @Test
    @DisplayName("Senza chiave, o con una chiave vuota, report e withdraw si fermano prima di costruire la facciata")
    void missingKey() {
        for (String value : new String[]{null, "", "  "}) {
            env.put("BEGRAPE_REPORTER_KEY", value);
            for (String[] args : new String[][]{{"report", D, "CVE-1", "high"}, {"withdraw", D, "CVE-1"}}) {
                assertError(runWith(b -> {
                    throw new AssertionError("facciata costruita senza credenziali");
                }, args), 1, "BEGRAPE_REPORTER_KEY");
            }
        }
    }

    @Test
    @DisplayName("Una chiave non valida è un errore che non ne riporta il valore")
    void invalidKeyIsNotPrinted() {
        env.put("BEGRAPE_REPORTER_KEY", KEY.substring(0, 60));
        assertError(runReal("report", D, "CVE-1", "high"), 1, "chiave privata");
        assertThat(stderr()).doesNotContainIgnoringCase(KEY.substring(2, 60));
    }

    @Test
    @Tag("rf-04_05")
    @DisplayName("rf-04_05 status e verify non usano la chiave: anche se non è valida arrivano fino al nodo")
    void readsIgnoreKey() throws IOException {
        env.put("BEGRAPE_NODE_URL", closedPortUrl());
        env.put("BEGRAPE_REPORTER_KEY", "non-valida");
        assertError(runReal("report", D, "CVE-1", "high"), 1, "chiave privata");
        assertError(runReal("status", A), 1, "non risponde");
        assertError(runReal("verify", A), 1, "non risponde");
    }

    @Test
    @DisplayName("Una chiave messa per errore in un argomento o in un URL non compare, nemmeno se è malformata")
    void misplacedKeysAreNotPrinted() {
        String typo = KEY.substring(0, 30) + "g" + KEY.substring(31);
        for (String key : List.of(KEY, KEY.substring(2), KEY.substring(0, 65), KEY + "0", typo)) {
            for (String[] args : new String[][]{{key}, {key, A}, {"status", key}, {"verify", key}, {"report", D, key, "high"},
                    {"report", D, "CVE-1", key}, {"withdraw", D, key}, {"withdraw", D, "CVE-1", key}}) {
                assertError(run(args), 64);
                assertNoKey(key);
            }
            env.put("BEGRAPE_NODE_URL", key);
            assertError(runReal("status", A), 1, "BEGRAPE_NODE_URL");
            assertNoKey(key);
            env.remove("BEGRAPE_NODE_URL");
            env.put("BEGRAPE_IPFS_URL", key);
            assertError(runReal("verify", A), 1, "BEGRAPE_IPFS_URL");
            assertNoKey(key);
            env.remove("BEGRAPE_IPFS_URL");
        }
    }

    /** Neanche un pezzo riconoscibile della chiave. */
    void assertNoKey(String key) {
        assertThat(stderr()).doesNotContainIgnoringCase(key.substring(2, 20)).doesNotContainIgnoringCase(key.substring(40, 60));
    }

    @Test
    @DisplayName("Di un URL configurato si mostrano solo schema, host e porta: il resto può contenere credenziali")
    void urlCredentialsAreNotPrinted() throws IOException {
        String origin = closedPortUrl();
        String url = origin.replace("http://", "http://utente:segreta@") + "/v3/segreta?k=segreta";
        env.put("BEGRAPE_NODE_URL", url);
        assertError(runReal("status", A), 1, "Il nodo del registro " + origin + " non risponde");
        assertThat(stderr()).doesNotContain("segreta").doesNotContain("utente");
        // la barra nella password rende l'URL ambiguo: si rifiuta senza mostrarlo
        env.put("BEGRAPE_NODE_URL", "http://utente:segr/eta@127.0.0.1:1");
        assertError(runReal("status", A), 1, "BEGRAPE_NODE_URL");
        assertThat(stderr()).doesNotContain("segr").doesNotContain("utente");

        env.remove("BEGRAPE_NODE_URL");
        env.put("BEGRAPE_IPFS_URL", url);
        String purl = registerWithSbom("pkg:maven/x/s@1", Sha256.sha256(SBOM), "ipfs://" + CID);
        assertThat(runWith(b -> b.registry(registry).build(), "verify", purl)).isZero();
        assertThat(stdout()).startsWith("NON_VERIFICABILE ").contains(origin).doesNotContain("segreta").doesNotContain("utente");
    }

    @Test
    @DisplayName("Configurazione errata: indirizzo del registro, URL dell'archivio e nodo irraggiungibile")
    void invalidConfiguration() throws IOException {
        env.put("BEGRAPE_NODE_URL", closedPortUrl());
        assertError(runReal("status", A), 1, "BEGRAPE_NODE_URL", "non risponde");
        env.put("BEGRAPE_REGISTRY_ADDRESS", "0x1");
        assertError(runReal("status", A), 1, "indirizzo del registro");
        env.remove("BEGRAPE_REGISTRY_ADDRESS");
        for (String url : List.of("non è un url", "127.0.0.1:5001", "ftp://x", "file:relativo", "http://")) {
            env.put("BEGRAPE_IPFS_URL", url);
            assertError(runReal("verify", A), 1, "BEGRAPE_IPFS_URL");
        }
        for (String url : List.of("127.0.0.1:8545", "ftp://x", "http://", "http://x:porta", "http://x y")) {
            env.put("BEGRAPE_NODE_URL", url);
            assertError(runReal("status", A), 1, "BEGRAPE_NODE_URL non contiene un URL");
        }
        env.remove("BEGRAPE_NODE_URL");
        // l'archivio serve solo a verify: gli altri comandi non ne controllano la configurazione
        assertOutput(run("status", A), "INTEGRO");
    }

    @Test
    @DisplayName("Una variabile vuota, come quelle passate da Docker Compose, vale come assente")
    void blankVariablesUseDefaults() {
        env.putAll(Map.of("BEGRAPE_NODE_URL", "", "BEGRAPE_REGISTRY_ADDRESS", " ", "BEGRAPE_IPFS_URL", ""));
        // l'indirizzo vuoto verrebbe rifiutato dal builder: se si costruisce, vale il predefinito
        assertOutput(runWith(b -> {
            b.build().close();
            return b.registry(registry).build();
        }, "verify", A), "NON_VERIFICABILE componente registrato senza SBOM propria");
    }

    @Test
    @DisplayName("Un'eccezione imprevista diventa un errore leggibile, senza stack trace né dettagli interni")
    void unexpectedException() {
        assertError(runWith(b -> {
            throw new IllegalStateException("dettaglio " + KEY);
        }, "status", A), 1, "IllegalStateException");
        assertThat(stderr()).doesNotContain("dettaglio");
        registry.unreachable();
        assertError(run("status", A), 1, "non risponde");
        assertError(run("verify", A), 1, "non risponde");
    }

    @Test
    @DisplayName("Il client del registro si chiude una volta, sia in caso di successo sia di errore")
    void closesRegistry() {
        var closed = new AtomicInteger();
        var closeable = (RegistryClient) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[]{RegistryClient.class, AutoCloseable.class}, (proxy, method, args) -> {
                    if (method.getName().equals("close")) {
                        return closed.incrementAndGet() < 0;
                    }
                    try {
                        return method.invoke(registry, args);
                    } catch (InvocationTargetException e) {
                        throw e.getCause();
                    }
                });
        assertThat(runWith(b -> b.registry(closeable).build(), "status", A)).isZero();
        assertThat(closed).hasValue(1);
        registry.unreachable();
        assertThat(runWith(b -> b.registry(closeable).build(), "status", A)).isEqualTo(1);
        assertThat(closed).hasValue(2);
    }

    // --- processo e catena reali ---

    @Test
    @DisplayName("main: il codice di run diventa quello del processo e l'output è in UTF-8 con qualsiasi locale")
    void mainPropagatesExitCode() throws Exception {
        Process p = process(Map.of("BEGRAPE_NODE_URL", closedPortUrl()), "status");
        assertThat(p.exitValue()).isEqualTo(64);
        assertThat(p.getInputStream().readAllBytes()).isEmpty();
        assertThat(new String(p.getErrorStream().readAllBytes(), StandardCharsets.UTF_8)).contains(". Azione: ");
        p = process(Map.of(), "status", "pkg:maven/x/a");
        assertThat(new String(p.getErrorStream().readAllBytes(), StandardCharsets.UTF_8)).contains("non è valido");
        p = process(Map.of("BEGRAPE_NODE_URL", closedPortUrl()), "status", A);
        assertThat(p.exitValue()).isEqualTo(1);
    }

    static Process process(Map<String, String> environment, String... args) throws Exception {
        var command = new ArrayList<>(List.of(Path.of(System.getProperty("java.home"), "bin", "java").toString(),
                "-cp", System.getProperty("java.class.path"), BeGrapeCli.class.getName()));
        command.addAll(List.of(args));
        var builder = new ProcessBuilder(command);
        builder.environment().keySet().removeIf(name -> name.startsWith("BEGRAPE_"));
        builder.environment().put("LC_ALL", "C");
        builder.environment().putAll(environment);
        Process p = builder.start();
        if (!p.waitFor(60, TimeUnit.SECONDS)) {
            p.destroyForcibly();
            throw new AssertionError("la CLI non è terminata entro 60 s");
        }
        return p;
    }

    @Test
    @Tag("rf-08_10")
    @Tag("rf-11_01")
    @Tag("rf-11_02")
    @DisplayName("rf-08_10 rf-11_01 rf-11_02 i quattro comandi contro Anvil con l'archivio su file system")
    void commandsOnAnvil() throws Exception {
        try (AnvilNode node = AnvilNode.start()) {
            var admin = AnvilNode.account(0);
            String address = Web3jRegistryClient.deploy(node.url(), admin, Duration.ofSeconds(30));
            String sbomRef;
            try (BeGrape bg = BeGrape.builder().nodeUrl(node.url()).registryAddress(address)
                    .credentials(Optional.of(key(admin))).archive(new FileSystemArchive(dir)).build()) {
                bg.grantRole(Role.REGISTRANT, admin.getAddress());
                bg.grantRole(Role.REPORTER, AnvilNode.account(2).getAddress());
                sbomRef = bg.registerSbom(new SbomDocument(Optional.of(A), Map.of(A, "MIT", D, "MIT"), Map.of(A, List.of(D))),
                        Optional.of(SBOM)).projectRef().orElseThrow();
            }
            env.putAll(Map.of("BEGRAPE_NODE_URL", node.url(), "BEGRAPE_REGISTRY_ADDRESS", address,
                    "BEGRAPE_IPFS_URL", dir.toUri().toString()));
            assertOutput(runReal("status", A), "INTEGRO");
            assertOutput(runReal("status", B), "NON_REGISTRATO");

            env.put("BEGRAPE_REPORTER_KEY", key(AnvilNode.account(3)));
            assertError(runReal("report", D, "CVE-1", "high"), 1, "REPORTER_ROLE");
            env.put("BEGRAPE_REPORTER_KEY", KEY);
            // il registro indica un componente assente con il suo id: 64 cifre esadecimali che non sono una chiave
            assertError(runReal("report", B, "CVE-1", "high"), 1, Hash.sha3String(B), "non è registrato");
            assertOutput(runReal("report", D, "ghsa-ABCD", "high"), "SEGNALATA GHSA-abcd su " + D);
            assertError(runReal("report", D, "GHSA-abcd", "high"), 1, "già segnalata");
            env.remove("BEGRAPE_REPORTER_KEY");
            assertOutput(runReal("status", A), "COLPITO high",
                    "  GHSA-abcd high ereditata da " + D + " percorso: " + A + " → " + D);

            env.put("BEGRAPE_REPORTER_KEY", KEY);
            assertOutput(runReal("withdraw", D, "GHSA-ABCD"), "RITIRATA GHSA-abcd su " + D);
            assertError(runReal("withdraw", D, "GHSA-ABCD"), 1, "non ha una segnalazione attiva");
            env.remove("BEGRAPE_REPORTER_KEY");
            assertOutput(runReal("status", D), "INTEGRO", "  GHSA-abcd high diretta da " + D + " percorso: " + D + " (ritirata)");

            assertOutput(runReal("verify", A), "CONFORME hash coincidente");
            Path file = Path.of(URI.create(sbomRef));
            byte[] content = Files.readAllBytes(file);
            content[0] ^= 1;
            Files.write(file, content);
            assertOutput(runReal("verify", A), "NON_CONFORME la SBOM archiviata è stata alterata");
            Files.delete(file);
            assertThat(runReal("verify", A)).isZero();
            assertThat(stdout()).startsWith("NON_VERIFICABILE SBOM non recuperabile: ");
        }
    }
}
