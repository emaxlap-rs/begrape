package it.team34.begrape.testkit;

import it.team34.begrape.types.SbomDocument;
import it.team34.begrape.types.Severity;
import it.team34.begrape.types.Vulnerability;
import it.team34.begrape.interfaces.Scanner;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Scanner finto: restituisce le vulnerabilità configurate per i purl presenti nella SBOM analizzata. */
public class FakeScanner implements Scanner {

    private final List<Vulnerability> known = new ArrayList<>();
    private boolean available = true;
    private int scanCount;
    private SbomDocument lastSbom;

    public FakeScanner with(String purl, String id, Severity severity) {
        known.add(new Vulnerability(id, purl, severity));
        return this;
    }

    public FakeScanner absent() {
        available = false;
        return this;
    }

    public int scanCount() {
        return scanCount;
    }

    public SbomDocument lastSbom() {
        return lastSbom;
    }

    @Override
    public boolean isAvailable() {
        return available;
    }

    @Override
    public String version() {
        return "0.115.0-fake";
    }

    @Override
    public Optional<String> databaseDate() {
        return Optional.of("2026-12-01T00:00:00Z");
    }

    @Override
    public List<Vulnerability> scan(SbomDocument sbom) {
        scanCount++;
        lastSbom = sbom;
        return known.stream().filter(v -> sbom.licenses().containsKey(v.purl())).toList();
    }
}
