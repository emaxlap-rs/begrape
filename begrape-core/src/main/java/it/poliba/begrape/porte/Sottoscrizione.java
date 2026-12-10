package it.poliba.begrape.porte;

/** Sottoscrizione attiva agli alert; close() la interrompe. */
public interface Sottoscrizione extends AutoCloseable {
    @Override
    void close();
}
