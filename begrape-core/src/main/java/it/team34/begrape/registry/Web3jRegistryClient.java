package it.team34.begrape.registry;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.NetworkNotAllowedException;
import it.team34.begrape.errors.RegistryUnreachableException;
import it.team34.begrape.interfaces.AlertListener;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.Subscription;
import it.team34.begrape.registry.contract.BeGrapeLedger;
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
import org.web3j.protocol.core.RemoteFunctionCall;
import org.web3j.protocol.core.methods.request.EthFilter;
import org.web3j.protocol.core.methods.response.Log;
import org.web3j.protocol.http.HttpService;
import org.web3j.tx.RawTransactionManager;
import org.web3j.tx.ReadonlyTransactionManager;
import org.web3j.tx.TransactionManager;
import org.web3j.tx.gas.DefaultGasProvider;
import org.web3j.tx.response.PollingTransactionReceiptProcessor;
import org.web3j.utils.Numeric;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;

/**
 * Client web3j per il registro BeGrapeLedger (connessione e letture; le transazioni sono nella #28).
 * Purl, licenza e riferimento SBOM si leggono dai log {@code ComponentRegistered}.
 */
public class Web3jRegistryClient implements RegistryClient, AutoCloseable {

    public static final long CHAIN_ID_ANVIL = 31337;
    private static final String REGISTRATION_SIGNATURE = EventEncoder.encode(BeGrapeLedger.COMPONENTREGISTERED_EVENT);

    private final String url;
    private final String address;
    private final Web3j web3j;
    private final ScheduledExecutorService executor;
    private final BeGrapeLedger contract;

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
        OkHttpClient http = new OkHttpClient.Builder()
                .connectTimeout(timeout).readTimeout(timeout).writeTimeout(timeout).build();
        this.executor = Executors.newScheduledThreadPool(2, r -> {
            Thread t = new Thread(r, "begrape-web3j");
            t.setDaemon(true);
            return t;
        });
        this.web3j = Web3j.build(new HttpService(nodeUrl, http), 500, executor);
        TransactionManager tm = credentials.<TransactionManager>map(c -> new RawTransactionManager(
                        web3j, c, CHAIN_ID_ANVIL,
                        new PollingTransactionReceiptProcessor(web3j, 200, Math.max(1, (int) (timeout.toMillis() / 200)))))
                .orElseGet(() -> new ReadonlyTransactionManager(web3j,
                        "0x0000000000000000000000000000000000000000"));
        this.contract = BeGrapeLedger.load(registryAddress, web3j, tm, new DefaultGasProvider());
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
            networkVerified = false;
            throw new RegistryUnreachableException(url, e);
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

    private <T> T read(RemoteFunctionCall<T> call) {
        verifyNetwork();
        try {
            return call.send();
        } catch (IOException e) {
            networkVerified = false;
            throw new RegistryUnreachableException(url, e);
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
        } catch (IOException e) {
            networkVerified = false;
            throw new RegistryUnreachableException(url, e);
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

    // --- scritture e sottoscrizioni (implementate nella #28) ---

    @Override
    public String register(RegistrationRequest request) {
        throw new UnsupportedOperationException("Implementato nella #28");
    }

    @Override
    public int registerBatch(List<RegistrationRequest> batch) {
        throw new UnsupportedOperationException("Implementato nella #28");
    }

    @Override
    public void report(String purl, String vulnerabilityId, Severity severity) {
        throw new UnsupportedOperationException("Implementato nella #28");
    }

    @Override
    public void withdraw(String purl, String vulnerabilityId) {
        throw new UnsupportedOperationException("Implementato nella #28");
    }

    @Override
    public void grantRole(Role role, String address) {
        throw new UnsupportedOperationException("Implementato nella #28");
    }

    @Override
    public void revokeRole(Role role, String address) {
        throw new UnsupportedOperationException("Implementato nella #28");
    }

    @Override
    public Subscription subscribe(Set<String> purl, AlertListener listener) {
        throw new UnsupportedOperationException("Implementato nella #28");
    }

    @Override
    public void close() {
        web3j.shutdown();
        executor.shutdownNow();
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