package it.poliba.begrape.servizi;

import it.poliba.begrape.dominio.Ruolo;
import it.poliba.begrape.porte.ClientRegistro;

/** Concessione e revoca dei ruoli; il contratto accetta solo l'amministratore (rf-13_01–03). */
public class ServizioRuoli {

    private final ClientRegistro registro;

    public ServizioRuoli(ClientRegistro registro) {
        this.registro = registro;
    }

    public void concedi(Ruolo ruolo, String indirizzo) {
        registro.concediRuolo(ruolo, indirizzo);
    }

    public void revoca(Ruolo ruolo, String indirizzo) {
        registro.revocaRuolo(ruolo, indirizzo);
    }
}
