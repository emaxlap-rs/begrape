package it.poliba.begrape.errori;

/** SBOM illeggibile o con un grafo non utilizzabile (per esempio un ciclo). */
public class SbomNonValidaException extends BeGrapeException {
    public SbomNonValidaException(String causa, Throwable origine) {
        super(causa, "rigenerare la SBOM CycloneDX in JSON (mvn verify la produce in target/begrape/bom.json)", origine);
    }
}
