package it.team34.begrape.port;

import it.team34.begrape.domain.Component;
import it.team34.begrape.domain.RegistrationRequest;
import it.team34.begrape.domain.Role;
import it.team34.begrape.domain.Severity;
import it.team34.begrape.domain.VulnerabilityReport;

import java.util.List;
import java.util.Optional;
import java.util.Set;

/** Port to the blockchain registry. Purls are already in canonical form. */
public interface RegistryClient {

    /** true if the node responds within the timeout. */
    boolean isAvailable();

    Optional<Component> component(String purl);

    List<String> directDependencies(String purl);

    List<String> directDependents(String purl);

    /** Reports on the component itself, including withdrawn ones. */
    List<VulnerabilityReport> reports(String purl);

    boolean isActivelyReported(String purl, String vulnerabilityId);

    long componentCount();

    /** Purl of the component at position {@code index} in registration order (rescan, rf-14_01). */
    String purlAt(long index);

    /** Registers a component; throws ComponentAlreadyRegisteredException if it is already present (rf-06_02). */
    String register(RegistrationRequest request);

    /** Registers a batch in order; skips those already registered and returns how many it registered. */
    int registerBatch(List<RegistrationRequest> batch);

    void report(String purl, String vulnerabilityId, Severity severity);

    void withdraw(String purl, String vulnerabilityId);

    void grantRole(Role role, String address);

    void revokeRole(Role role, String address);

    Subscription subscribe(Set<String> purl, AlertListener listener);
}
