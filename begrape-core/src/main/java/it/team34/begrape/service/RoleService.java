package it.team34.begrape.service;

import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.types.Role;

/** Concessione e revoca dei ruoli; il contratto accetta solo l'amministratore (rf-13_01–03). */
public class RoleService {

    private final RegistryClient registry;

    public RoleService(RegistryClient registry) {
        this.registry = registry;
    }

    public void grant(Role role, String address) {
        registry.grantRole(role, address);
    }

    public void revoke(Role role, String address) {
        registry.revokeRole(role, address);
    }
}
