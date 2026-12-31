package it.team34.begrape.errors;

/** Il registro rifiuta l'account: ruolo mancante o non è il segnalatore originale (rf-05_03, rf-12_*). */
public class UnauthorizedAccountException extends BeGrapeException {
    public UnauthorizedAccountException(String account, String requirement) {
        super("L'account " + account + " non è autorizzato: " + requirement,
                "chiedere all'amministratore del registro di concedere il ruolo, oppure usare le credenziali corrette");
    }
}
