package it.team34.begrape.testkit;

import it.team34.begrape.types.Alert;
import it.team34.begrape.types.Component;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.Severity;
import it.team34.begrape.types.VulnerabilityReport;
import it.team34.begrape.errors.ComponentAlreadyRegisteredException;
import it.team34.begrape.errors.ComponentNotRegisteredException;
import it.team34.begrape.errors.DependencyNotRegisteredException;
import it.team34.begrape.errors.MissingCredentialsException;
import it.team34.begrape.errors.RegistryUnreachableException;
import it.team34.begrape.errors.ReportNotActiveException;
import it.team34.begrape.errors.UnauthorizedAccountException;
import it.team34.begrape.errors.VulnerabilityAlreadyReportedException;
import it.team34.begrape.interfaces.AlertListener;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.interfaces.Subscription;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Registro in memoria con la stessa semantica di BeGrapeLedger: errori, salti del batch, propagazione con un alert
 * per nodo. L'account corrente si sceglie con {@link #asAccount(String)}; {@code null} = sola lettura.
 */
public class InMemoryRegistryClient implements RegistryClient {

    public static final String ADMIN = "0xadmin";

    private final Map<String, Component> components = new LinkedHashMap<>();
    private final Map<String, List<String>> dependents = new HashMap<>();
    private final Map<String, List<VulnerabilityReport>> reports = new HashMap<>();
    private final Map<Role, Set<String>> roles = new EnumMap<>(Role.class);
    private final List<Map.Entry<Set<String>, AlertListener>> subscribers = new CopyOnWriteArrayList<>();
    private final List<Alert> emittedAlerts = new ArrayList<>();
    private final List<List<RegistrationRequest>> receivedBatches = new ArrayList<>();
    private String account = ADMIN;
    private boolean available = true;
    private long block = 1;
    private int transactions;

    public InMemoryRegistryClient() {
        for (Role r : Role.values()) {
            roles.put(r, new HashSet<>());
        }
    }

    // --- controllo del fake ---

    public InMemoryRegistryClient asAccount(String account) {
        this.account = account;
        return this;
    }

    /**
     * Vista dello stesso registro con un account fisso ({@code null} = sola lettura): ogni chiamata imposta
     * l'account prima di delegare. Serve a chi usa più client con credenziali diverse.
     */
    public RegistryClient view(String viewAccount) {
        return (RegistryClient) Proxy.newProxyInstance(RegistryClient.class.getClassLoader(),
                new Class<?>[]{RegistryClient.class}, (proxy, method, args) -> {
                    synchronized (this) {
                        String previous = account;
                        account = viewAccount;
                        try {
                            return method.invoke(this, args);
                        } catch (InvocationTargetException e) {
                            throw e.getCause();
                        } finally {
                            account = previous;
                        }
                    }
                });
    }

    public InMemoryRegistryClient withRole(Role role, String account) {
        roles.get(role).add(account);
        return this;
    }

    public InMemoryRegistryClient unreachable() {
        this.available = false;
        return this;
    }

    public List<Alert> emittedAlerts() {
        return List.copyOf(emittedAlerts);
    }

    public List<List<RegistrationRequest>> receivedBatches() {
        return List.copyOf(receivedBatches);
    }

    /** Numero di transazioni andate a buon fine (rf-04_05: zero senza credenziali). */
    public int transactions() {
        return transactions;
    }

    public boolean hasRole(Role role, String account) {
        return roles.get(role).contains(account);
    }

    // --- letture ---

    private void ensureReachable() {
        if (!available) {
            throw new RegistryUnreachableException("in-memory");
        }
    }

    @Override
    public boolean isAvailable() {
        return available;
    }

    @Override
    public synchronized Optional<Component> component(String purl) {
        ensureReachable();
        return Optional.ofNullable(components.get(purl));
    }

    @Override
    public synchronized List<String> directDependencies(String purl) {
        ensureReachable();
        Component c = components.get(purl);
        return c == null ? List.of() : c.dependencies();
    }

    @Override
    public synchronized List<String> directDependents(String purl) {
        ensureReachable();
        return List.copyOf(dependents.getOrDefault(purl, List.of()));
    }

    @Override
    public synchronized List<VulnerabilityReport> reports(String purl) {
        ensureReachable();
        return List.copyOf(reports.getOrDefault(purl, List.of()));
    }

    @Override
    public synchronized boolean isActivelyReported(String purl, String vulnerabilityId) {
        ensureReachable();
        return find(purl, vulnerabilityId).filter(VulnerabilityReport::isActive).isPresent();
    }

    @Override
    public synchronized long componentCount() {
        ensureReachable();
        return components.size();
    }

    @Override
    public synchronized String purlAt(long index) {
        return new ArrayList<>(components.keySet()).get((int) index);
    }

    // --- scritture ---

    private void require(Role role, String operation) {
        ensureReachable();
        if (account == null) {
            throw new MissingCredentialsException(operation);
        }
        if (!roles.get(role).contains(account)) {
            throw new UnauthorizedAccountException(account, "manca il ruolo " + role.contractName());
        }
    }

    @Override
    public synchronized String register(RegistrationRequest request) {
        require(Role.REGISTRANT, "register");
        if (components.containsKey(request.purl())) {
            throw new ComponentAlreadyRegisteredException(request.purl());
        }
        checkDependencies(request, Set.of());
        write(request);
        transactions++;
        return request.purl();
    }

    @Override
    public synchronized int registerBatch(List<RegistrationRequest> batch) {
        require(Role.REGISTRANT, "registerBatch");
        receivedBatches.add(List.copyOf(batch));
        // controllo preventivo: una dipendenza mancante annulla tutto il lotto
        Set<String> inBatch = new HashSet<>();
        for (RegistrationRequest r : batch) {
            if (!components.containsKey(r.purl())) {
                checkDependencies(r, inBatch);
            }
            inBatch.add(r.purl());
        }
        int added = 0;
        for (RegistrationRequest r : batch) {
            if (!components.containsKey(r.purl())) {
                write(r);
                added++;
            }
        }
        transactions++;
        return added;
    }

    private void checkDependencies(RegistrationRequest r, Set<String> registeredBefore) {
        for (String d : r.dependencies()) {
            if (!components.containsKey(d) && !registeredBefore.contains(d)) {
                throw new DependencyNotRegisteredException(d);
            }
        }
    }

    private void write(RegistrationRequest r) {
        components.put(r.purl(), new Component(r.purl(), r.license(), account, Instant.ofEpochSecond(block++),
                r.sbomHash(), r.sbomRef(), r.dependencies()));
        for (String d : r.dependencies()) {
            dependents.computeIfAbsent(d, k -> new ArrayList<>()).add(r.purl());
        }
    }

    @Override
    public synchronized void report(String purl, String vulnerabilityId, Severity severity) {
        require(Role.REPORTER, "report");
        if (!components.containsKey(purl)) {
            throw new ComponentNotRegisteredException(purl);
        }
        Optional<VulnerabilityReport> existing = find(purl, vulnerabilityId);
        if (existing.filter(VulnerabilityReport::isActive).isPresent()) {
            throw new VulnerabilityAlreadyReportedException(purl, vulnerabilityId);
        }
        List<VulnerabilityReport> list = reports.computeIfAbsent(purl, k -> new ArrayList<>());
        VulnerabilityReport added = new VulnerabilityReport(vulnerabilityId, severity, account,
                Instant.ofEpochSecond(block), false, Optional.empty());
        existing.ifPresentOrElse(r -> list.set(list.indexOf(r), added), () -> list.add(added));
        propagate(purl, vulnerabilityId, severity);
        transactions++;
    }

    private void propagate(String origin, String vulnerabilityId, Severity severity) {
        long b = block++;
        String tx = "0x" + Long.toHexString(b);
        Set<String> seen = new HashSet<>();
        var queue = new ArrayDeque<String>();
        seen.add(origin);
        queue.add(origin);
        while (!queue.isEmpty()) {
            String n = queue.poll();
            Alert a = new Alert(n, origin, vulnerabilityId, severity, b, tx);
            emittedAlerts.add(a);
            for (var s : subscribers) {
                if (s.getKey().contains(n)) {
                    s.getValue().onAlert(a);
                }
            }
            for (String m : dependents.getOrDefault(n, List.of())) {
                if (seen.add(m)) {
                    queue.add(m);
                }
            }
        }
    }

    @Override
    public synchronized void withdraw(String purl, String vulnerabilityId) {
        require(Role.REPORTER, "withdraw");
        VulnerabilityReport r = find(purl, vulnerabilityId).filter(VulnerabilityReport::isActive)
                .orElseThrow(() -> new ReportNotActiveException(purl, vulnerabilityId));
        if (!r.reporter().equals(account)) {
            throw new UnauthorizedAccountException(account, "non è il segnalatore originale di " + vulnerabilityId);
        }
        List<VulnerabilityReport> list = reports.get(purl);
        list.set(list.indexOf(r), new VulnerabilityReport(vulnerabilityId, r.severity(), r.reporter(), r.reportedAt(),
                true, Optional.of(Instant.ofEpochSecond(block++))));
        transactions++;
    }

    private Optional<VulnerabilityReport> find(String purl, String vulnerabilityId) {
        return reports.getOrDefault(purl, List.of()).stream()
                .filter(r -> r.vulnerabilityId().equals(vulnerabilityId)).findFirst();
    }

    @Override
    public synchronized void grantRole(Role role, String address) {
        requireAdmin();
        roles.get(role).add(address);
        transactions++;
    }

    @Override
    public synchronized void revokeRole(Role role, String address) {
        requireAdmin();
        roles.get(role).remove(address);
        transactions++;
    }

    private void requireAdmin() {
        ensureReachable();
        if (account == null) {
            throw new MissingCredentialsException("gestione ruoli");
        }
        if (!ADMIN.equals(account)) {
            throw new UnauthorizedAccountException(account, "manca il ruolo DEFAULT_ADMIN_ROLE");
        }
    }

    @Override
    public Subscription subscribe(Set<String> purl, AlertListener listener) {
        var entry = Map.entry(Set.copyOf(purl), listener);
        subscribers.add(entry);
        return () -> subscribers.remove(entry);
    }
}
