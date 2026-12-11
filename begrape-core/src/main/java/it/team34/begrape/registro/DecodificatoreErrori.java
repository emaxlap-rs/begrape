package it.team34.begrape.registro;

import it.team34.begrape.errori.AccountNonAutorizzatoException;
import it.team34.begrape.errori.BeGrapeException;
import it.team34.begrape.errori.ComponenteGiaRegistratoException;
import it.team34.begrape.errori.ComponenteNonRegistratoException;
import it.team34.begrape.errori.DipendenzaNonRegistrataException;
import it.team34.begrape.errori.IdentificativoNonValidoException;
import it.team34.begrape.errori.SegnalazioneNonAttivaException;
import it.team34.begrape.errori.VulnerabilitaGiaSegnalataException;
import org.web3j.crypto.Hash;

import java.util.Map;
import java.util.function.Function;

/**
 * Traduce i dati di revert del contratto nelle eccezioni della libreria (rf-05_03). Gli id (bytes32) si risolvono
 * in purl con la funzione fornita; gli id di vulnerabilità sono ASCII allineato a sinistra.
 */
public final class DecodificatoreErrori {

    private static final Map<String, String> RUOLI = Map.of(
            "0x" + "0".repeat(64), "DEFAULT_ADMIN_ROLE",
            Hash.sha3String("REGISTRANT_ROLE"), "REGISTRANT_ROLE",
            Hash.sha3String("REPORTER_ROLE"), "REPORTER_ROLE");

    private final Function<String, String> purlDaId;

    /** @param purlDaId da id esadecimale (0x…) a purl; se non noto restituisce l'id stesso */
    public DecodificatoreErrori(Function<String, String> purlDaId) {
        this.purlDaId = purlDaId;
    }

    static String selettore(String firma) {
        return Hash.sha3String(firma).substring(0, 10);
    }

    /** @param dati dati del revert in esadecimale; {@code account} è il mittente della transazione */
    public BeGrapeException decodifica(String dati, String account) {
        if (dati == null || dati.length() < 10) {
            return sconosciuto(dati);
        }
        String sel = dati.substring(0, 10).toLowerCase();
        String args = dati.substring(10);
        String p0 = parola(args, 0);
        String p1 = parola(args, 1);
        if (sel.equals(selettore("AlreadyRegistered(bytes32)"))) {
            return new ComponenteGiaRegistratoException(purlDaId.apply(p0));
        } else if (sel.equals(selettore("DependencyNotRegistered(bytes32)"))) {
            return new DipendenzaNonRegistrataException(purlDaId.apply(p0));
        } else if (sel.equals(selettore("NotRegistered(bytes32)"))) {
            return new ComponenteNonRegistratoException(purlDaId.apply(p0));
        } else if (sel.equals(selettore("SelfDependency(bytes32)"))) {
            return new BeGrapeException("Il componente " + purlDaId.apply(p0) + " dichiara sé stesso come dipendenza",
                    "correggere il grafo delle dipendenze nella SBOM");
        } else if (sel.equals(selettore("DuplicateDependency(bytes32,bytes32)"))) {
            return new BeGrapeException("Il componente " + purlDaId.apply(p0) + " dichiara due volte la dipendenza "
                    + purlDaId.apply(p1), "togliere la dipendenza duplicata");
        } else if (sel.equals(selettore("EmptyVulnId()"))) {
            return new IdentificativoNonValidoException("");
        } else if (sel.equals(selettore("AlreadyReported(bytes32,bytes32)"))) {
            return new VulnerabilitaGiaSegnalataException(purlDaId.apply(p0), CodificaId.decodifica(p1));
        } else if (sel.equals(selettore("NotReported(bytes32,bytes32)"))
                || sel.equals(selettore("AlreadyWithdrawn(bytes32,bytes32)"))) {
            return new SegnalazioneNonAttivaException(purlDaId.apply(p0), CodificaId.decodifica(p1));
        } else if (sel.equals(selettore("NotOriginalReporter(bytes32,bytes32)"))) {
            return new AccountNonAutorizzatoException(account,
                    "non è il segnalatore originale di " + CodificaId.decodifica(p1) + " su " + purlDaId.apply(p0));
        } else if (sel.equals(selettore("AccessControlUnauthorizedAccount(address,bytes32)"))) {
            String indirizzo = "0x" + p0.substring(26);
            return new AccountNonAutorizzatoException(indirizzo, "manca il ruolo " + RUOLI.getOrDefault(p1, p1));
        }
        return sconosciuto(dati);
    }

    private static String parola(String args, int i) {
        int da = i * 64;
        return args.length() >= da + 64 ? "0x" + args.substring(da, da + 64).toLowerCase() : "0x";
    }

    private static BeGrapeException sconosciuto(String dati) {
        return new BeGrapeException("Il registro ha rifiutato la transazione (dati del revert: " + dati + ")",
                "verificare che l'indirizzo del registro sia quello di BeGrapeLedger e che il contratto sia aggiornato");
    }
}
