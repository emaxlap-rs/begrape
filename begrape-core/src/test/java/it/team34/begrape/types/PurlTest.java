package it.team34.begrape.types;

import it.team34.begrape.errors.InvalidPurlException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PurlTest {

    @Test
    @Tag("rnf-13")
    @DisplayName("rnf-13 purl canonico, versione obbligatoria, SNAPSHOT riconosciuto")
    void purl() {
        assertThat(Purl.canonicalize(" pkg:maven/x/a@1?type=jar ")).isEqualTo("pkg:maven/x/a@1?type=jar");
        assertThat(Purl.isValid("pkg:maven/x/a@1")).isTrue();
        assertThat(Purl.isValid("pkg:maven/x/a")).isFalse();
        assertThat(Purl.isValid("pkg:maven/x/a@")).isFalse();
        assertThat(Purl.isValid("ciao")).isFalse();
        assertThat(Purl.isValid(null)).isFalse();
        assertThatThrownBy(() -> Purl.canonicalize("ciao")).isInstanceOf(InvalidPurlException.class);
        assertThat(Purl.isSnapshot("pkg:maven/x/a@1.0-SNAPSHOT")).isTrue();
        assertThat(Purl.isSnapshot("pkg:maven/x/a@1.0")).isFalse();
    }
}
