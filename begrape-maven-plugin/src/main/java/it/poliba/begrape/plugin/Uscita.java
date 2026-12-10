package it.poliba.begrape.plugin;

/** Log della build, indipendente da Maven per i test. */
public interface Uscita {
    void info(String messaggio);

    void avviso(String messaggio);
}
