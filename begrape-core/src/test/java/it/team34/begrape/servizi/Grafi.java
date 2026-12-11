package it.team34.begrape.servizi;

import it.team34.begrape.dominio.DocumentoSbom;
import it.team34.begrape.dominio.Ruolo;
import it.team34.begrape.testkit.ArchivioInMemoria;
import it.team34.begrape.testkit.ClientRegistroInMemoria;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Grafi di prova condivisi dai test dei servizi. */
final class Grafi {
    static final String A = "pkg:maven/it.team34/app-a@1.0.0";
    static final String B = "pkg:maven/it.team34/livello-b@1.0.0";
    static final String C = "pkg:maven/it.team34/livello-c@1.0.0";
    static final String D = "pkg:maven/it.team34/livello-d@1.0.0";
    static final String REG = "0xregistrante";
    static final String SEG = "0xsegnalatore";
    static final String SEG2 = "0xsegnalatore2";

    private Grafi() {
    }

    static ClientRegistroInMemoria registro() {
        return new ClientRegistroInMemoria().conRuolo(Ruolo.REGISTRANTE, REG).conRuolo(Ruolo.SEGNALATORE, SEG)
                .conRuolo(Ruolo.SEGNALATORE, SEG2);
    }

    /** Catena a → b → c → d con progetto a. */
    static DocumentoSbom catena() {
        Map<String, String> lic = new LinkedHashMap<>();
        for (String p : List.of(A, B, C, D)) {
            lic.put(p, "Apache-2.0");
        }
        return new DocumentoSbom(Optional.of(A), lic, Map.of(A, List.of(B), B, List.of(C), C, List.of(D)));
    }

    /** Registra la catena completa (progetto compreso). */
    static ClientRegistroInMemoria catenaRegistrata() {
        ClientRegistroInMemoria r = registro().comeAccount(REG);
        new ServizioRegistrazione(r, new ArchivioInMemoria(), s -> { }).registraSbom(catena(), Optional.of(new byte[]{1}));
        return r;
    }
}
