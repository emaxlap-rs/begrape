package it.team34.begrape.plugin;

/** Log della build, indipendente da Maven per i test. */
public interface Output {
    void info(String message);

    void warning(String message);
}
