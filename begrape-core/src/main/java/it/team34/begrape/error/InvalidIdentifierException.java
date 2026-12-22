package it.team34.begrape.error;

/** Vulnerability identifier that cannot be encoded in the contract's bytes32. */
public class InvalidIdentifierException extends BeGrapeException {
    public InvalidIdentifierException(String id) {
        super("L'identificativo di vulnerabilità \"" + id + "\" è vuoto, contiene caratteri non ASCII o supera 32 caratteri", "usare un identificativo CVE o GHSA (per esempio CVE-2021-44228)");
    }
}
