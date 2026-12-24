package it.team34.begrape.registry;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.ComponentAlreadyRegisteredException;
import it.team34.begrape.errors.ComponentNotRegisteredException;
import it.team34.begrape.errors.DependencyNotRegisteredException;
import it.team34.begrape.errors.InvalidIdentifierException;
import it.team34.begrape.errors.ReportNotActiveException;
import it.team34.begrape.errors.UnauthorizedAccountException;
import it.team34.begrape.errors.VulnerabilityAlreadyReportedException;
import org.web3j.crypto.Hash;

import java.util.Map;
import java.util.function.Function;

/**
 * Traduce i dati di revert del contratto nelle eccezioni della libreria (rf-05_03). Gli id (bytes32) si risolvono
 * in purl con la funzione fornita; gli id di vulnerabilità sono ASCII allineato a sinistra.
 */
public final class RevertDecoder {

    private static final Map<String, String> ROLES = Map.of(
            "0x" + "0".repeat(64), "DEFAULT_ADMIN_ROLE",
            Hash.sha3String("REGISTRANT_ROLE"), "REGISTRANT_ROLE",
            Hash.sha3String("REPORTER_ROLE"), "REPORTER_ROLE");

    private final Function<String, String> purlFromId;

    /** @param purlFromId da id esadecimale (0x…) a purl; se non noto restituisce l'id stesso */
    public RevertDecoder(Function<String, String> purlFromId) {
        this.purlFromId = purlFromId;
    }

    static String selector(String signature) {
        return Hash.sha3String(signature).substring(0, 10);
    }

    /** @param data dati del revert in esadecimale; {@code account} è il mittente della transazione */
    public BeGrapeException decode(String data, String account) {
        if (data == null || data.length() < 10) {
            return unknown(data);
        }
        String sel = data.substring(0, 10).toLowerCase();
        String args = data.substring(10);
        String w0 = word(args, 0);
        String w1 = word(args, 1);
        if (sel.equals(selector("AlreadyRegistered(bytes32)"))) {
            return new ComponentAlreadyRegisteredException(purlFromId.apply(w0));
        } else if (sel.equals(selector("DependencyNotRegistered(bytes32)"))) {
            return new DependencyNotRegisteredException(purlFromId.apply(w0));
        } else if (sel.equals(selector("NotRegistered(bytes32)"))) {
            return new ComponentNotRegisteredException(purlFromId.apply(w0));
        } else if (sel.equals(selector("SelfDependency(bytes32)"))) {
            return new BeGrapeException("Il componente " + purlFromId.apply(w0) + " dichiara sé stesso come dipendenza",
                    "correggere il grafo delle dipendenze nella SBOM");
        } else if (sel.equals(selector("DuplicateDependency(bytes32,bytes32)"))) {
            return new BeGrapeException("Il componente " + purlFromId.apply(w0) + " dichiara due volte la dipendenza "
                    + purlFromId.apply(w1), "togliere la dipendenza duplicata");
        } else if (sel.equals(selector("EmptyVulnId()"))) {
            return new InvalidIdentifierException("");
        } else if (sel.equals(selector("AlreadyReported(bytes32,bytes32)"))) {
            return new VulnerabilityAlreadyReportedException(purlFromId.apply(w0), IdCodec.decode(w1));
        } else if (sel.equals(selector("NotReported(bytes32,bytes32)"))
                || sel.equals(selector("AlreadyWithdrawn(bytes32,bytes32)"))) {
            return new ReportNotActiveException(purlFromId.apply(w0), IdCodec.decode(w1));
        } else if (sel.equals(selector("NotOriginalReporter(bytes32,bytes32)"))) {
            return new UnauthorizedAccountException(account,
                    "non è il segnalatore originale di " + IdCodec.decode(w1) + " su " + purlFromId.apply(w0));
        } else if (sel.equals(selector("AccessControlUnauthorizedAccount(address,bytes32)"))) {
            String address = "0x" + w0.substring(26);
            return new UnauthorizedAccountException(address, "manca il ruolo " + ROLES.getOrDefault(w1, w1));
        }
        return unknown(data);
    }

    private static String word(String args, int i) {
        int from = i * 64;
        return args.length() >= from + 64 ? "0x" + args.substring(from, from + 64).toLowerCase() : "0x";
    }

    private static BeGrapeException unknown(String data) {
        return new BeGrapeException("Il registro ha rifiutato la transazione (dati del revert: " + data + ")",
                "verificare che l'indirizzo del registro sia quello di BeGrapeLedger e che il contratto sia aggiornato");
    }
}
