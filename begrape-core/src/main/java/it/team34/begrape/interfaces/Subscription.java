package it.team34.begrape.interfaces;

/** Iscrizione attiva agli alert; close() la interrompe. */
public interface Subscription extends AutoCloseable {
    @Override
    void close();
}
