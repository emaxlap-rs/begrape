package it.team34.begrape.registro;

import it.team34.begrape.errori.AccountNonAutorizzatoException;
import it.team34.begrape.errori.BeGrapeException;
import it.team34.begrape.errori.IdentificativoNonValidoException;
import it.team34.begrape.errori.SegnalazioneNonAttivaException;
import it.team34.begrape.errori.VulnerabilitaGiaSegnalataException;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.web3j.utils.Numeric;

import static org.assertj.core.api.Assertions.assertThat;

class DecodificatoreErroriTest {

    static final String ID = "11".repeat(32);
    static final String CVE = Numeric.toHexStringNoPrefix(CodificaId.codifica("CVE-2021-44228"));
    private final DecodificatoreErrori d = new DecodificatoreErrori(id -> id.equals("0x" + ID) ? "pkg:maven/x/a@1" : id);

    private static String dati(String firma, String... parole) {
        return DecodificatoreErrori.selettore(firma) + String.join("", parole);
    }

    @Test
    @Tag("rf-05_03")
    @Tag("rnf-16")
    @DisplayName("rf-05_03 rnf-16 ogni errore del contratto diventa un'eccezione con causa e azione")
    void tuttiGliErrori() {
        assertThat(d.decodifica(dati("SelfDependency(bytes32)", ID), "0x1")).hasMessageContaining("sé stesso");
        assertThat(d.decodifica(dati("DuplicateDependency(bytes32,bytes32)", ID, ID), "0x1")).hasMessageContaining("due volte");
        assertThat(d.decodifica(dati("EmptyVulnId()"), "0x1")).isInstanceOf(IdentificativoNonValidoException.class);
        assertThat(d.decodifica(dati("AlreadyReported(bytes32,bytes32)", ID, CVE), "0x1"))
                .isInstanceOf(VulnerabilitaGiaSegnalataException.class).hasMessageContaining("CVE-2021-44228")
                .hasMessageContaining("pkg:maven/x/a@1");
        assertThat(d.decodifica(dati("AlreadyWithdrawn(bytes32,bytes32)", ID, CVE), "0x1"))
                .isInstanceOf(SegnalazioneNonAttivaException.class);
        assertThat(d.decodifica(dati("NotOriginalReporter(bytes32,bytes32)", ID, CVE), "0xabc"))
                .isInstanceOf(AccountNonAutorizzatoException.class).hasMessageContaining("0xabc");
        String ruoloIgnoto = "22".repeat(32);
        assertThat(d.decodifica(dati("AccessControlUnauthorizedAccount(address,bytes32)", "00".repeat(12) + "ab".repeat(20), ruoloIgnoto), "0x1"))
                .hasMessageContaining("0x" + "ab".repeat(20)).hasMessageContaining(ruoloIgnoto);
        BeGrapeException ignoto = d.decodifica("0xdeadbeef", "0x1");
        assertThat(ignoto.causa()).contains("0xdeadbeef");
        assertThat(ignoto.azioneCorrettiva()).isNotBlank();
        assertThat(d.decodifica(null, "0x1")).hasMessageContaining("Azione:");
        assertThat(d.decodifica(dati("NotRegistered(bytes32)"), "0x1")).hasMessageContaining("0x");
    }
}
