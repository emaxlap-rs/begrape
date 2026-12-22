package it.team34.begrape.errors;

/** SBOM illeggibile o con un grafo inutilizzabile (ad esempio un ciclo). */
public class InvalidSbomException extends BeGrapeException {
    public InvalidSbomException(String reason, Throwable cause) {
        super(reason, "rigenerare la SBOM CycloneDX in JSON (mvn verify la produce in target/begrape/bom.json)", cause);
    }
}
