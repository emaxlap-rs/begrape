package it.team34.begrape.errori;

/** Il registro rifiuta l'account: ruolo mancante o non è il segnalatore originale (rf-05_03, rf-12_*). */
public class AccountNonAutorizzatoException extends BeGrapeException {
    public AccountNonAutorizzatoException(String account, String requisito) {
        super("L'account " + account + " non è autorizzato: " + requisito,
                "chiedere all'amministratore del registro di concedere il ruolo, oppure usare le credenziali corrette");
    }
}
