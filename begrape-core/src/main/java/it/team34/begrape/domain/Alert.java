package it.team34.begrape.domain;

/** Alert delivered to subscribers (rf-08_04, rf-09_02). */
public record Alert(String affected, String origin, String vulnerabilityId, Severity severity,
                    long block, String transactionHash) {
}
