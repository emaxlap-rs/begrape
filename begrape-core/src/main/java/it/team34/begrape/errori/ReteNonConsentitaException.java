package it.team34.begrape.errori;

/** Rete diversa da Anvil locale (rnf-25). */
public class ReteNonConsentitaException extends BeGrapeException {
    public ReteNonConsentitaException(long chainId) {
        super("Il registro è su una rete con chainId " + chainId, "BeGrape opera solo su una rete locale Anvil (chainId 31337)");
    }
}
