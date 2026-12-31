package it.team34.begrape.service;

import it.team34.begrape.testkit.InMemoryRegistryClient;
import it.team34.begrape.types.Role;
import it.team34.begrape.types.SbomDocument;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/** Grafi di prova per i test dei servizi. */
final class Graphs {
    static final String A = "pkg:maven/it.team34/app-a@1.0.0";
    static final String B = "pkg:maven/it.team34/livello-b@1.0.0";
    static final String C = "pkg:maven/it.team34/livello-c@1.0.0";
    static final String D = "pkg:maven/it.team34/livello-d@1.0.0";
    static final String REGISTRANT = "0xregistrante";

    private Graphs() {
    }

    /** Registro vuoto, con l'account registrante attivo. */
    static InMemoryRegistryClient registry() {
        return new InMemoryRegistryClient().withRole(Role.REGISTRANT, REGISTRANT).asAccount(REGISTRANT);
    }

    /** Catena a → b → c → d con progetto a. */
    static SbomDocument chain() {
        Map<String, String> licenses = new LinkedHashMap<>();
        for (String p : List.of(A, B, C, D)) {
            licenses.put(p, "Apache-2.0");
        }
        return new SbomDocument(Optional.of(A), licenses, Map.of(A, List.of(B), B, List.of(C), C, List.of(D)));
    }
}
