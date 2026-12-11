package it.team34.begrape.porte;

import it.team34.begrape.dominio.Componente;
import it.team34.begrape.dominio.Gravita;
import it.team34.begrape.dominio.RichiestaRegistrazione;
import it.team34.begrape.dominio.Ruolo;
import it.team34.begrape.dominio.Segnalazione;

import java.util.List;
import java.util.Optional;
import java.util.Set;

/** Porta verso il registro su blockchain. I purl sono già in forma canonica. */
public interface ClientRegistro {

    /** true se il nodo risponde entro il timeout. */
    boolean disponibile();

    Optional<Componente> componente(String purl);

    List<String> dipendenzeDirette(String purl);

    List<String> dipendentiDiretti(String purl);

    /** Segnalazioni del componente stesso, ritirate incluse. */
    List<Segnalazione> segnalazioni(String purl);

    boolean segnalataAttiva(String purl, String idVulnerabilita);

    long numeroComponenti();

    /** Purl del componente in posizione {@code i} nell'ordine di registrazione (riscansione, rf-14_01). */
    String purlAllIndice(long i);

    /** Registra un componente; lancia ComponenteGiaRegistratoException se è già presente (rf-06_02). */
    String registra(RichiestaRegistrazione richiesta);

    /** Registra un lotto in ordine; salta i già registrati e restituisce quanti ne ha registrati. */
    int registraBatch(List<RichiestaRegistrazione> lotto);

    void segnala(String purl, String idVulnerabilita, Gravita gravita);

    void ritira(String purl, String idVulnerabilita);

    void concediRuolo(Ruolo ruolo, String indirizzo);

    void revocaRuolo(Ruolo ruolo, String indirizzo);

    Sottoscrizione sottoscrivi(Set<String> purl, AscoltatoreAlert ascoltatore);
}
