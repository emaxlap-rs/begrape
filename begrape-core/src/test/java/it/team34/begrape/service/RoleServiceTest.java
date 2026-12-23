package it.team34.begrape.service;

import it.team34.begrape.errors.UnauthorizedAccountException;
import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.RegistrationRequest;
import it.team34.begrape.types.Role;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class RoleServiceTest {

    private static final String COMPONENT = "pkg:maven/it.team34/level-d@1.0.0";
    private static final String REGISTRANT = "0xregistrant";
    private static final String NEW_ACCOUNT = "0xnew";

    private final InMemoryRegistryClient registry = new InMemoryRegistryClient()
            .withRole(Role.REGISTRANT, REGISTRANT);

    @Test
    @Tag("rf-13_01")
    @Tag("rf-13_02")
    @Tag("rf-13_03")
    @Tag("rf-13_05")
    @DisplayName("rf-13_01 rf-13_02 rf-13_03 rf-13_05 ruoli: concessione, revoca, solo amministratore, dati intatti")
    void roles() {
        registry.asAccount(InMemoryRegistryClient.ADMIN);
        var roles = new RoleService(registry);
        roles.grant(Role.REGISTRANT, NEW_ACCOUNT);
        assertThat(registry.hasRole(Role.REGISTRANT, NEW_ACCOUNT)).isTrue();
        registry.asAccount(NEW_ACCOUNT).register(RegistrationRequest.dependency(COMPONENT, "", List.of()));
        registry.asAccount(InMemoryRegistryClient.ADMIN);
        roles.revoke(Role.REGISTRANT, NEW_ACCOUNT);
        assertThat(registry.hasRole(Role.REGISTRANT, NEW_ACCOUNT)).isFalse();
        assertThat(registry.component(COMPONENT).orElseThrow().registrant()).isEqualTo(NEW_ACCOUNT);
        registry.asAccount(REGISTRANT);
        assertThatThrownBy(() -> roles.grant(Role.REPORTER, REGISTRANT))
                .isInstanceOf(UnauthorizedAccountException.class);
        assertThatThrownBy(() -> roles.revoke(Role.REGISTRANT, REGISTRANT))
                .isInstanceOf(UnauthorizedAccountException.class);
    }
}
