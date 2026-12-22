package it.team34.begrape.domain;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SeverityTest {

    @Test
    @Tag("rf-03_01")
    @DisplayName("rf-03_01 severity: tolerant conversion and threshold")
    void severity() {
        assertThat(Severity.from("Critical")).isEqualTo(Severity.CRITICAL);
        assertThat(Severity.from("boh")).isEqualTo(Severity.UNKNOWN);
        assertThat(Severity.from(null)).isEqualTo(Severity.UNKNOWN);
        assertThat(Severity.HIGH.isAtLeast(Severity.HIGH)).isTrue();
        assertThat(Severity.MEDIUM.isAtLeast(Severity.HIGH)).isFalse();
        assertThat(Severity.NEGLIGIBLE.isAtLeast(Severity.LOW)).isFalse();
        assertThat(Severity.UNKNOWN.isReportable()).isFalse();
        assertThat(Severity.LOW.text()).isEqualTo("low");
    }

    @Test
    @DisplayName("The order of the constants matches the Severity enum of the contract")
    void contractOrder() {
        assertThat(Severity.values()).containsExactly(Severity.UNKNOWN, Severity.NEGLIGIBLE, Severity.LOW,
                Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL);
    }
}
