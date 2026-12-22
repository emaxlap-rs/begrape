package it.team34.begrape.domain;

/** Registry roles (rf-12_*, rf-13_*). */
public enum Role {
    REGISTRANT("REGISTRANT_ROLE"),
    REPORTER("REPORTER_ROLE");

    private final String contractName;

    Role(String contractName) {
        this.contractName = contractName;
    }

    public String contractName() {
        return contractName;
    }
}
