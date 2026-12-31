package it.team34.begrape.registry;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.InvalidIdentifierException;
import it.team34.begrape.errors.ReportNotActiveException;
import it.team34.begrape.errors.UnauthorizedAccountException;
import it.team34.begrape.errors.VulnerabilityAlreadyReportedException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.web3j.utils.Numeric;

import static org.assertj.core.api.Assertions.assertThat;

class RevertDecoderTest {

    static final String ID = "11".repeat(32);
    static final String CVE = Numeric.toHexStringNoPrefix(IdCodec.encode("CVE-2021-44228"));
    private final RevertDecoder decoder = new RevertDecoder(id -> id.equals("0x" + ID) ? "pkg:maven/x/a@1" : id);

    private static String data(String signature, String... words) {
        return RevertDecoder.selector(signature) + String.join("", words);
    }

    @Test
    @Tag("rf-05_03")
    @Tag("rnf-16")
    @DisplayName("rf-05_03 rnf-16 ogni errore del contratto diventa un'eccezione con causa e azione")
    void allErrors() {
        assertThat(decoder.decode(data("SelfDependency(bytes32)", ID), "0x1")).hasMessageContaining("sé stesso");
        assertThat(decoder.decode(data("DuplicateDependency(bytes32,bytes32)", ID, ID), "0x1"))
                .hasMessageContaining("due volte");
        assertThat(decoder.decode(data("EmptyVulnId()"), "0x1")).isInstanceOf(InvalidIdentifierException.class);
        assertThat(decoder.decode(data("AlreadyReported(bytes32,bytes32)", ID, CVE), "0x1"))
                .isInstanceOf(VulnerabilityAlreadyReportedException.class).hasMessageContaining("CVE-2021-44228")
                .hasMessageContaining("pkg:maven/x/a@1");
        assertThat(decoder.decode(data("AlreadyWithdrawn(bytes32,bytes32)", ID, CVE), "0x1"))
                .isInstanceOf(ReportNotActiveException.class);
        assertThat(decoder.decode(data("NotOriginalReporter(bytes32,bytes32)", ID, CVE), "0xabc"))
                .isInstanceOf(UnauthorizedAccountException.class).hasMessageContaining("0xabc");
        String unknownRole = "22".repeat(32);
        assertThat(decoder.decode(data("AccessControlUnauthorizedAccount(address,bytes32)",
                "00".repeat(12) + "ab".repeat(20), unknownRole), "0x1"))
                .hasMessageContaining("0x" + "ab".repeat(20)).hasMessageContaining(unknownRole);
        BeGrapeException unknown = decoder.decode("0xdeadbeef", "0x1");
        assertThat(unknown.reason()).contains("0xdeadbeef");
        assertThat(unknown.correctiveAction()).isNotBlank();
        assertThat(decoder.decode(null, "0x1")).hasMessageContaining("Azione:");
        assertThat(decoder.decode(data("NotRegistered(bytes32)"), "0x1")).hasMessageContaining("0x");
    }
}
