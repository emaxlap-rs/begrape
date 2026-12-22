package it.team34.begrape.error;

/** Network other than local Anvil (rnf-25). */
public class NetworkNotAllowedException extends BeGrapeException {
    public NetworkNotAllowedException(long chainId) {
        super("Il registro è su una rete con chainId " + chainId, "BeGrape opera solo su una rete locale Anvil (chainId 31337)");
    }
}
