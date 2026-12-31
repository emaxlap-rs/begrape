package it.team34.begrape.registry;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.DependencyNotRegisteredException;
import it.team34.begrape.errors.MissingCredentialsException;
import it.team34.begrape.errors.NetworkNotAllowedException;
import it.team34.begrape.errors.RegistryUnreachableException;
import it.team34.begrape.interfaces.AlertListener;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.Subscription;
import it.team34.begrape.registry.contract.BeGrapeLedger;
import it.team34.begrape.types.Alert;
import it.team34.begrape.types.Component;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.Severity;
import it.team34.begrape.types.VulnerabilityReport;
import okhttp3.OkHttpClient;
import org.web3j.abi.EventEncoder;
import org.web3j.crypto.Credentials;
import org.web3j.crypto.Hash;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.DefaultBlockParameter;
import org.web3j.protocol.core.DefaultBlockParameterName;
import org.web3j.protocol.core.RemoteFunctionCall;
import org.web3j.protocol.core.Response;
import org.web3j.protocol.core.methods.request.EthFilter;
import org.web3j.protocol.core.methods.request.Transaction;
import org.web3j.protocol.core.methods.response.EthBlock;
import org.web3j.protocol.core.methods.response.EthEstimateGas;
import org.web3j.protocol.core.methods.response.Log;
import org.web3j.protocol.core.methods.response.TransactionReceipt;
import org.web3j.protocol.exceptions.ClientConnectionException;
import org.web3j.protocol.exceptions.TransactionException;
import org.web3j.protocol.http.HttpService;
import org.web3j.tx.RawTransactionManager;
import org.web3j.tx.ReadonlyTransactionManager;
import org.web3j.tx.TransactionManager;
import org.web3j.tx.gas.ContractGasProvider;
import org.web3j.tx.response.PollingTransactionReceiptProcessor;
import org.web3j.utils.Numeric;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

/**
 * Client web3j per il registro BeGrapeLedger. Purl, licenza e riferimento SBOM si leggono dai log
 * {@code ComponentRegistered} (in storage il contratto tiene solo il purl, per l'evento {@code Alert}); le chiusure e
 * la mappa id → purl stanno in cache perché non cambiano, le segnalazioni no (§6.6). Ogni scrittura fa una sola
 * {@code eth_estimateGas}: un revert si decodifica prima di spendere gas e il limite è la stima × 1,2 (§6.5).
 */
public class Web3jRegistryClient implements RegistryClient, AutoCloseable {

    public static final long CHAIN_ID_ANVIL = 31337;
    static final long MAX_BATCH_GAS = 15_000_000;
    private static final long POLLING_MILLIS = 500;
    private static final System.Logger LOGGER = System.getLogger(Web3jRegistryClient.class.getName());
    private static final String REGISTRATION_SIGNATURE = EventEncoder.encode(BeGrapeLedger.COMPONENTREGISTERED_EVENT);
    private static final String ALERT_SIGNATURE = EventEncoder.encode(BeGrapeLedger.ALERT_EVENT);

    private final String url;
    private final String address;
    private final Optional<Credentials> credentials;
    private final Web3j web3j;
    private final ScheduledExecutorService executor;
    private final BeGrapeLedger contract;
    private final TransactionManager transactions;
    private final EstimatedGas gas = new EstimatedGas();
    private final RevertDecoder decoder = new RevertDecoder(this::purlFromIdOrId);

    /** Dati estratti dall'evento ComponentRegistered. */
    private record Registration(String purl, String license, String sbomRef) {
    }

    private final Map<String, Registration> registrations = new ConcurrentHashMap<>();
    private final List<String> order = new ArrayList<>();
    private final Map<String, List<String>> dependencies = new ConcurrentHashMap<>();
    private BigInteger nextBlock = BigInteger.ZERO;
    private volatile boolean networkVerified;

    public Web3jRegistryClient(String nodeUrl, String registryAddress, Optional<Credentials> credentials,
                               Duration timeout) {
        this.url = nodeUrl;
        this.address = registryAddress;
        this.credentials = credentials;
        // callTimeout copre l'intera richiesta: gli altri limiti ripartono a ogni byte ricevuto o inviato (rnf-06)
        OkHttpClient http = new OkHttpClient.Builder()
                .callTimeout(timeout).connectTimeout(timeout).readTimeout(timeout).writeTimeout(timeout).build();
        this.executor = Executors.newScheduledThreadPool(2, r -> {
            Thread t = new Thread(r, "begrape-web3j");
            t.setDaemon(true);
            return t;
        });
        this.web3j = Web3j.build(new HttpService(nodeUrl, http), POLLING_MILLIS, executor);
        TransactionManager tm = credentials.<TransactionManager>map(c -> new RawTransactionManager(
                        web3j, c, CHAIN_ID_ANVIL,
                        new PollingTransactionReceiptProcessor(web3j, 200, Math.max(1, (int) (timeout.toMillis() / 200)))))
                .orElseGet(() -> new ReadonlyTransactionManager(web3j,
                        "0x0000000000000000000000000000000000000000"));
        this.transactions = tm;
        this.contract = BeGrapeLedger.load(registryAddress, web3j, tm, gas);
    }

    /** Distribuisce un nuovo registro (test, demo); restituisce l'indirizzo. */
    public static String deploy(String nodeUrl, Credentials credentials, Duration timeout) {
        try (var c = new Web3jRegistryClient(nodeUrl, "0x0000000000000000000000000000000000000000",
                Optional.of(credentials), timeout)) {
            c.verifyNetwork();
            BigInteger estimate = c.estimate(Transaction.createContractTransaction(
                    credentials.getAddress(), null, null, BeGrapeLedger.BINARY));
            c.gas.set(estimate);
            return BeGrapeLedger.deploy(c.web3j, c.transactions, c.gas).send().getContractAddress();
        } catch (BeGrapeException e) {
            throw e;
        } catch (Exception e) {
            throw new BeGrapeException("Deploy del registro non riuscito: " + e.getMessage(),
                    "controllare che il nodo sia Anvil e che l'account abbia fondi", e);
        }
    }

    public String address() {
        return address;
    }

    // --- rete ---

    /** Verifica in tempo reale che il nodo risponda e appartenga alla rete locale Anvil. */
    @Override
    public boolean isAvailable() {
        try {
            checkChainId();
            return true;
        } catch (RegistryUnreachableException e) {
            return false;
        }
    }

    /** Controlla raggiungibilità e chainId del nodo (rnf-25), aggiornando lo stato di verifica. */
    private void checkChainId() {
        long chainId;
        try {
            chainId = web3j.ethChainId().send().getChainId().longValueExact();
        } catch (IOException | RuntimeException e) {
            throw unreachable(e);
        }
        if (chainId != CHAIN_ID_ANVIL) {
            networkVerified = false;
            throw new NetworkNotAllowedException(chainId);
        }
        networkVerified = true;
    }

    /** Verifica la rete locale Anvil (rnf-25) se non è già confermata o dopo un errore di rete. */
    void verifyNetwork() {
        if (networkVerified) {
            return;
        }
        checkChainId();
    }

    /** Nodo irraggiungibile o che risponde con un errore HTTP: la rete va verificata di nuovo prima della prossima operazione. */
    private RegistryUnreachableException unreachable(Exception cause) {
        networkVerified = false;
        return new RegistryUnreachableException(url, cause);
    }

    private <T> T read(RemoteFunctionCall<T> call) {
        verifyNetwork();
        try {
            return call.send();
        } catch (IOException | ClientConnectionException e) {
            throw unreachable(e);
        } catch (Exception e) {
            throw new BeGrapeException(
                    "Lettura dal registro " + address + " non riuscita: " + e.getMessage(),
                    "verificare che all'indirizzo ci sia BeGrapeLedger (begrape.registryAddress / BEGRAPE_REGISTRY_ADDRESS)",
                    e);
        }
    }

    // --- identificativi e log di registrazione ---

    static byte[] id(String purl) {
        return Hash.sha3(purl.getBytes(StandardCharsets.UTF_8));
    }

    private static String hex(byte[] bytes) {
        return Numeric.toHexString(bytes);
    }

    /** Legge i nuovi log ComponentRegistered dall'ultimo blocco esaminato. */
    private synchronized void updateRegistrations() {
        verifyNetwork();
        try {
            BigInteger latest = web3j.ethBlockNumber().send().getBlockNumber();
            if (nextBlock.compareTo(latest) > 0) {
                return; // nessun nuovo blocco
            }
            var filter = new EthFilter(DefaultBlockParameter.valueOf(nextBlock),
                    DefaultBlockParameter.valueOf(latest), address)
                    .addSingleTopic(REGISTRATION_SIGNATURE);
            var response = web3j.ethGetLogs(filter).send();
            if (response.hasError()) {
                throw new IOException(response.getError().getMessage());
            }
            for (var entry : response.getLogs()) {
                Log log = (Log) entry.get();
                var ev = BeGrapeLedger.getComponentRegisteredEventFromLog(log);
                String id = hex(ev.componentId);
                if (registrations.putIfAbsent(id, new Registration(ev.purl, ev.license, ev.sbomRef)) == null) {
                    order.add(ev.purl);
                }
            }
            nextBlock = latest.add(BigInteger.ONE);
        } catch (IOException | ClientConnectionException e) {
            throw unreachable(e);
        }
    }

    private Optional<Registration> registration(String idHex) {
        Registration r = registrations.get(idHex);
        if (r == null) {
            updateRegistrations();
            r = registrations.get(idHex);
        }
        return Optional.ofNullable(r);
    }

    private String purlFromId(String idHex) {
        return registration(idHex).map(Registration::purl).orElseThrow(() -> new BeGrapeException(
                "Il registro contiene l'id " + idHex + " senza evento di registrazione",
                "verificare che i log del nodo non siano stati potati (usare un nodo con i log completi)"));
    }

    /** Come {@link #purlFromId}, ma se il purl non è noto restituisce l'id: serve per i messaggi d'errore. */
    private String purlFromIdOrId(String idHex) {
        try {
            return registration(idHex).map(Registration::purl).orElse(idHex);
        } catch (BeGrapeException e) {
            return idHex;
        }
    }

    // --- letture ---

    @Override
    public Optional<Component> component(String purl) {
        byte[] id = id(purl);
        if (!read(contract.isRegistered(id))) {
            return Optional.empty();
        }
        var t = read(contract.getComponent(id));
        Registration r = registration(hex(id)).orElse(new Registration(purl, "", ""));
        Optional<String> hash = Arrays32.isZero(t.component3())
                ? Optional.empty() : Optional.of(Numeric.toHexStringNoPrefix(t.component3()));
        return Optional.of(new Component(purl, r.license(), t.component1(),
                Instant.ofEpochSecond(t.component2().longValue()), hash,
                r.sbomRef().isEmpty() ? Optional.empty() : Optional.of(r.sbomRef()), directDependencies(purl)));
    }

    @Override
    @SuppressWarnings("unchecked")
    public List<String> directDependencies(String purl) {
        List<String> cached = dependencies.get(purl);
        if (cached != null) {
            return cached;
        }
        List<byte[]> ids = read(contract.getDependencies(id(purl)));
        List<String> purls = ids.stream().map(b -> purlFromId(hex(b))).toList();
        if (!purls.isEmpty() || read(contract.isRegistered(id(purl)))) {
            dependencies.put(purl, purls); // gli archi sono immutabili e possono restare in cache
        }
        return purls;
    }

    @Override
    @SuppressWarnings("unchecked")
    public List<String> directDependents(String purl) {
        byte[] id = id(purl);
        long total = read(contract.getDependentsCount(id)).longValue();
        List<String> result = new ArrayList<>();
        for (long offset = 0; offset < total; offset += 500) {
            List<byte[]> page = read(contract.getDependents(id, BigInteger.valueOf(offset), BigInteger.valueOf(500)));
            page.forEach(b -> result.add(purlFromId(hex(b))));
        }
        return result;
    }

    @Override
    @SuppressWarnings("unchecked")
    public List<VulnerabilityReport> reports(String purl) {
        List<BeGrapeLedger.Vulnerability> entries = read(contract.getVulnerabilities(id(purl)));
        return entries.stream().map(v -> new VulnerabilityReport(
                IdCodec.decode(v.id), Severity.values()[v.severity.intValueExact()], v.reporter,
                Instant.ofEpochSecond(v.reportedAt.longValue()), v.withdrawn,
                v.withdrawn ? Optional.of(Instant.ofEpochSecond(v.withdrawnAt.longValue())) : Optional.empty()))
                .toList();
    }

    @Override
    public boolean isActivelyReported(String purl, String vulnerabilityId) {
        return read(contract.isReported(id(purl), IdCodec.encode(vulnerabilityId)));
    }

    @Override
    public synchronized long componentCount() {
        updateRegistrations();
        return order.size();
    }

    @Override
    public synchronized String purlAt(long index) {
        if (index >= order.size()) {
            updateRegistrations();
        }
        return order.get((int) index);
    }

    // --- scritture ---

    private Credentials credentialsFor(String operation) {
        return credentials.orElseThrow(() -> new MissingCredentialsException(operation));
    }

    /** Una sola eth_estimateGas; un revert si decodifica qui, prima di spendere gas (§6.5). */
    private BigInteger estimate(Transaction tx) {
        try {
            EthEstimateGas response = web3j.ethEstimateGas(tx).send();
            if (response.hasError()) {
                throw decoder.decode(revertData(response.getError()), tx.getFrom());
            }
            return response.getAmountUsed();
        } catch (IOException | ClientConnectionException e) {
            throw unreachable(e);
        }
    }

    private static String revertData(Response.Error error) {
        Object data = error.getData();
        if (data instanceof String s && s.startsWith("0x")) {
            return s;
        }
        String text = String.valueOf(data);
        int i = text.indexOf("0x");
        return i >= 0 ? text.substring(i).replaceAll("[^0-9a-fA-Fx].*", "") : error.getMessage();
    }

    /** Stima, imposta il limite a stima × 1,2 e invia attendendo la ricevuta. */
    private synchronized TransactionReceipt send(String operation, RemoteFunctionCall<TransactionReceipt> call) {
        Credentials c = credentialsFor(operation);
        verifyNetwork();
        BigInteger estimate = estimate(Transaction.createEthCallTransaction(c.getAddress(), address, call.encodeFunctionCall()));
        return sendWithEstimate(operation, call, estimate);
    }

    private TransactionReceipt sendWithEstimate(String operation, RemoteFunctionCall<TransactionReceipt> call,
                                                BigInteger estimate) {
        gas.set(estimate);
        try {
            return call.send();
        } catch (IOException | ClientConnectionException e) {
            throw unreachable(e);
        } catch (TransactionException e) {
            throw new BeGrapeException("La transazione " + operation + " è fallita: " + e.getMessage(),
                    "ripetere l'operazione; se persiste controllare lo stato del registro con le funzioni di lettura", e);
        } catch (Exception e) {
            throw new BeGrapeException("Invio della transazione " + operation + " non riuscito: " + e.getMessage(),
                    "controllare il nodo e le credenziali", e);
        }
    }

    @Override
    public String register(RegistrationRequest request) {
        send("register", contract.register(request.purl(), request.license(), hash(request),
                request.sbomRef().orElse(""), request.dependencies().stream().map(Web3jRegistryClient::id).toList()));
        return hex(id(request.purl()));
    }

    private static byte[] hash(RegistrationRequest request) {
        return request.sbomHash().map(Numeric::hexStringToByteArray).orElse(new byte[32]);
    }

    @Override
    public synchronized int registerBatch(List<RegistrationRequest> batch) {
        if (batch.isEmpty()) {
            return 0;
        }
        Credentials c = credentialsFor("registerBatch");
        verifyNetwork();
        Map<String, String> names = new HashMap<>();
        List<BeGrapeLedger.ComponentRegistration> entries = new ArrayList<>();
        for (RegistrationRequest r : batch) {
            names.put(hex(id(r.purl())), r.purl());
            r.dependencies().forEach(d -> names.put(hex(id(d)), d));
            entries.add(new BeGrapeLedger.ComponentRegistration(r.purl(), r.license(), hash(r),
                    r.sbomRef().orElse(""), r.dependencies().stream().map(Web3jRegistryClient::id).toList()));
        }
        var call = contract.registerBatch(entries);
        BigInteger estimate;
        try {
            estimate = estimate(Transaction.createEthCallTransaction(c.getAddress(), address, call.encodeFunctionCall()));
        } catch (BeGrapeException e) {
            // ri-decodifica con i purl del lotto, che possono non essere ancora nei log
            throw withBatchNames(e, names);
        }
        if (estimate.longValue() > MAX_BATCH_GAS && batch.size() > 1) {
            int half = batch.size() / 2;
            return registerBatch(batch.subList(0, half)) + registerBatch(batch.subList(half, batch.size()));
        }
        TransactionReceipt receipt = sendWithEstimate("registerBatch", call, estimate);
        return (int) receipt.getLogs().stream()
                .filter(l -> !l.getTopics().isEmpty() && l.getTopics().get(0).equals(REGISTRATION_SIGNATURE)).count();
    }

    private static BeGrapeException withBatchNames(BeGrapeException e, Map<String, String> names) {
        if (e instanceof DependencyNotRegisteredException) {
            for (var entry : names.entrySet()) {
                if (e.getMessage().contains(entry.getKey())) {
                    return new DependencyNotRegisteredException(entry.getValue());
                }
            }
        }
        return e;
    }

    @Override
    public void report(String purl, String vulnerabilityId, Severity severity) {
        send("report", contract.report(purl, IdCodec.encode(vulnerabilityId), BigInteger.valueOf(severity.ordinal())));
    }

    @Override
    public void withdraw(String purl, String vulnerabilityId) {
        send("withdraw", contract.withdraw(purl, IdCodec.encode(vulnerabilityId)));
    }

    @Override
    public void grantRole(Role role, String address) {
        send("grantRole", contract.grantRole(roleId(role), address));
    }

    @Override
    public void revokeRole(Role role, String address) {
        send("revokeRole", contract.revokeRole(roleId(role), address));
    }

    private static byte[] roleId(Role role) {
        return Hash.sha3(role.contractName().getBytes(StandardCharsets.UTF_8));
    }

    // --- sottoscrizione (rf-09_01) ---

    @Override
    public Subscription subscribe(Set<String> purl, AlertListener listener) {
        if (purl.isEmpty()) {
            // in un filtro sui log un insieme vuoto vale come "tutti i componenti"
            throw new BeGrapeException("Nessun componente indicato per la sottoscrizione agli alert",
                    "indicare almeno un purl da osservare");
        }
        verifyNetwork();
        var polling = new AlertPolling(purl.stream().map(p -> hex(id(p))).toArray(String[]::new), listener);
        polling.start();
        return polling;
    }

    /**
     * Sottoscrizione che interroga il nodo ogni {@value #POLLING_MILLIS} ms: legge i log dal primo blocco non ancora letto
     * e avanza solo se la lettura riesce, quindi gli alert emessi mentre il nodo non risponde arrivano quando torna. I filtri
     * di web3j non bastano: il nodo li dimenticherebbe a ogni riavvio, insieme agli alert emessi nel frattempo.
     */
    private final class AlertPolling implements Runnable, Subscription {

        private final String[] ids;
        private final AlertListener listener;
        private BigInteger nextUnread;
        /** Hash del blocco che precede {@code nextUnread}: se cambia, la blockchain è ripartita da zero. */
        private String lastReadHash;
        /** Ultimo problema segnalato, per scriverlo una volta sola; null se il nodo risponde. */
        private String problem;
        private volatile boolean closed;
        private ScheduledFuture<?> task;

        AlertPolling(String[] ids, AlertListener listener) {
            this.ids = ids;
            this.listener = listener;
        }

        /** Da qui in poi ogni alert viene ricevuto; fallisce se all'indirizzo non c'è un contratto. */
        void start() {
            try {
                var code = web3j.ethGetCode(address, DefaultBlockParameterName.LATEST).send();
                if (code.hasError()) {
                    throw new IOException(code.getError().getMessage());
                }
                if (Numeric.cleanHexPrefix(code.getCode()).isEmpty()) {
                    throw new BeGrapeException("All'indirizzo " + address + " non c'è nessun contratto",
                            "distribuire il registro o correggere l'indirizzo (registryAddress / BEGRAPE_REGISTRY_ADDRESS)");
                }
                markRead(block(DefaultBlockParameterName.LATEST));
            } catch (IOException | ClientConnectionException e) {
                throw unreachable(e);
            }
            task = executor.scheduleWithFixedDelay(this, POLLING_MILLIS, POLLING_MILLIS, TimeUnit.MILLISECONDS);
        }

        @Override
        public void run() {
            try {
                List<Log> logs = unreadLogs();
                if (problem != null) {
                    problem = null;
                    LOGGER.log(System.Logger.Level.INFO, "Il nodo " + url + " risponde di nuovo: ricezione degli alert ripresa");
                }
                for (Log log : logs) {
                    if (closed) {
                        return;
                    }
                    deliver(log, listener);
                }
            } catch (RuntimeException | Error e) {
                // Nessun errore deve uscire da qui: l'executor smetterebbe di interrogare il nodo, in silenzio.
                warnOnce(e instanceof BeGrapeException ? e.getMessage() : e.toString());
            }
        }

        private List<Log> unreadLogs() {
            verifyNetwork();
            try {
                EthBlock.Block latest = block(DefaultBlockParameterName.LATEST);
                if (nextUnread.signum() > 0 && !sameChain(latest)) {
                    nextUnread = BigInteger.ZERO;
                    LOGGER.log(System.Logger.Level.WARNING, "La blockchain del nodo " + url + " è ripartita da zero: gli alert si"
                            + " rileggono dal primo blocco. Azione: verificare che il registro sia di nuovo all'indirizzo " + address);
                }
                if (latest.getNumber().compareTo(nextUnread) < 0) {
                    return List.of(); // nessun nuovo blocco
                }
                var filter = new EthFilter(DefaultBlockParameter.valueOf(nextUnread),
                        DefaultBlockParameter.valueOf(latest.getNumber()), address)
                        .addSingleTopic(ALERT_SIGNATURE).addOptionalTopics(ids);
                var response = web3j.ethGetLogs(filter).send();
                if (response.hasError() || response.getLogs() == null) {
                    throw new IOException(response.hasError() ? response.getError().getMessage() : "log non disponibili");
                }
                List<Log> logs = response.getLogs().stream().map(l -> (Log) l.get()).toList();
                markRead(latest); // solo dopo aver letto i log: altrimenti un errore li farebbe perdere
                return logs;
            } catch (IOException | ClientConnectionException e) {
                throw unreachable(e);
            }
        }

        private void markRead(EthBlock.Block block) {
            nextUnread = block.getNumber().add(BigInteger.ONE);
            lastReadHash = block.getHash();
        }

        /** Il solo numero non basta: dopo un riavvio la nuova blockchain può essere già più lunga della precedente. */
        private boolean sameChain(EthBlock.Block latest) throws IOException {
            BigInteger lastRead = nextUnread.subtract(BigInteger.ONE);
            int comparison = latest.getNumber().compareTo(lastRead);
            if (comparison < 0) {
                return false;
            }
            EthBlock.Block block = comparison == 0 ? latest : block(DefaultBlockParameter.valueOf(lastRead));
            return block.getHash().equals(lastReadHash);
        }

        private EthBlock.Block block(DefaultBlockParameter position) throws IOException {
            EthBlock response = web3j.ethGetBlockByNumber(position, false).send();
            if (response.hasError() || response.getBlock() == null) {
                throw new IOException(response.hasError() ? response.getError().getMessage() : "blocco non trovato");
            }
            return response.getBlock();
        }

        private void warnOnce(String cause) {
            if (closed || executor.isShutdown() || cause.equals(problem)) {
                return;
            }
            problem = cause;
            LOGGER.log(System.Logger.Level.WARNING,
                    "Ricezione degli alert sospesa, riprende da sola quando il nodo risponde. " + cause);
        }

        @Override
        public void close() {
            closed = true;
            task.cancel(false);
        }
    }

    /** Consegna un alert. Un errore riguarda solo questo alert: quelli successivi si consegnano comunque. */
    private static void deliver(Log log, AlertListener listener) {
        Alert alert;
        try {
            alert = alert(log);
        } catch (RuntimeException e) {
            LOGGER.log(System.Logger.Level.ERROR,
                    "Alert della transazione " + log.getTransactionHash() + " non consegnato", e);
            return;
        }
        try {
            listener.onAlert(alert);
        } catch (RuntimeException | Error e) {
            LOGGER.log(System.Logger.Level.ERROR, "Il ricevitore non ha gestito l'alert " + alert, e);
        }
    }

    /** I quattro dati di rf-08_04 stanno tutti nell'evento. */
    private static Alert alert(Log log) {
        var ev = BeGrapeLedger.getAlertEventFromLog(log);
        return new Alert(ev.componentPurl, ev.originPurl, IdCodec.decode(ev.vulnId),
                Severity.values()[ev.severity.intValueExact()], log.getBlockNumber().longValue(),
                log.getTransactionHash());
    }

    @Override
    public void close() {
        web3j.shutdown();
        executor.shutdownNow();
    }

    /** Fornisce al wrapper il limite di gas stimato per la prossima transazione: mai un valore fisso (§6.5). */
    static final class EstimatedGas implements ContractGasProvider {
        private BigInteger limit = BigInteger.ZERO;

        void set(BigInteger estimate) {
            limit = estimate.multiply(BigInteger.valueOf(12)).divide(BigInteger.TEN);
        }

        @Override
        public BigInteger getGasPrice() {
            return BigInteger.valueOf(2_000_000_000L);
        }

        @Override
        public BigInteger getGasLimit(Transaction tx) {
            return limit;
        }

        @Override
        public BigInteger getGasLimit() {
            return limit;
        }
    }

    /** Controlla se un valore bytes32 contiene solo zeri. */
    private static final class Arrays32 {
        static boolean isZero(byte[] bytes) {
            for (byte x : bytes) {
                if (x != 0) {
                    return false;
                }
            }
            return true;
        }
    }
}