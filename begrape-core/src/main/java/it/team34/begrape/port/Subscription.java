package it.team34.begrape.port;

/** Active subscription to alerts; close() stops it. */
public interface Subscription extends AutoCloseable {
    @Override
    void close();
}
