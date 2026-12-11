package it.team34.begrape.testkit;

import it.team34.begrape.dominio.DocumentoSbom;
import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.dominio.Vulnerabilita;
import it.team34.begrape.porte.Scanner;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/** Scanner finto: restituisce le vulnerabilità configurate per i purl presenti nella SBOM analizzata. */
public class ScannerFinto implements Scanner {

    private final List<Vulnerabilita> note = new ArrayList<>();
    private boolean disponibile = true;
    private int analisi;
    private DocumentoSbom ultimaSbom;

    public ScannerFinto con(String purl, String id, Gravita gravita) {
        note.add(new Vulnerabilita(id, purl, gravita));
        return this;
    }

    public ScannerFinto assente() {
        disponibile = false;
        return this;
    }

    public int analisi() {
        return analisi;
    }

    public DocumentoSbom ultimaSbom() {
        return ultimaSbom;
    }

    @Override
    public boolean disponibile() {
        return disponibile;
    }

    @Override
    public String versione() {
        return "0.115.0-finto";
    }

    @Override
    public Optional<String> dataBaseDati() {
        return Optional.of("2026-12-01T00:00:00Z");
    }

    @Override
    public List<Vulnerabilita> analizza(DocumentoSbom sbom) {
        analisi++;
        ultimaSbom = sbom;
        return note.stream().filter(v -> sbom.licenze().containsKey(v.purl())).toList();
    }
}
