package it.team34.begrape.error;

/** SBOM unreadable or with an unusable graph (for example a cycle). */
public class InvalidSbomException extends BeGrapeException {
    public InvalidSbomException(String reason, Throwable cause) {
        super(reason, "rigenerare la SBOM CycloneDX in JSON (mvn verify la produce in target/begrape/bom.json)", cause);
    }
}
