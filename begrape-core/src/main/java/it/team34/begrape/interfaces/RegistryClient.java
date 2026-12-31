package it.team34.begrape.interfaces;

import it.team34.begrape.types.Component;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.Severity;
import it.team34.begrape.types.VulnerabilityReport;

import java.util.List;
import java.util.Optional;
import java.util.Set;

/** Porta verso il registro blockchain. I purl sono già in forma canonica. */
public interface RegistryClient {

    /** true se il nodo risponde entro il timeout. */
    boolean isAvailable();

    Optional<Component> component(String purl);

    List<String> directDependencies(String purl);

    List<String> directDependents(String purl);

    /** Segnalazioni sul componente stesso, ritirate comprese. */
    List<VulnerabilityReport> reports(String purl);

    boolean isActivelyReported(String purl, String vulnerabilityId);

    long componentCount();

    /** Purl del componente in posizione {@code index} nell'ordine di registrazione (rescan, rf-14_01). */
    String purlAt(long index);

    /** Registra un componente; lancia ComponentAlreadyRegisteredException se è già presente (rf-06_02). */
    String register(RegistrationRequest request);

    /** Registra un lotto in ordine; salta quelli già registrati e restituisce quanti ne ha registrati. */
    int registerBatch(List<RegistrationRequest> batch);

    void report(String purl, String vulnerabilityId, Severity severity);

    void withdraw(String purl, String vulnerabilityId);

    void grantRole(Role role, String address);

    void revokeRole(Role role, String address);

    Subscription subscribe(Set<String> purl, AlertListener listener);
}
