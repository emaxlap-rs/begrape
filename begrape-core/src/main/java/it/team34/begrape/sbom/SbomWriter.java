package it.team34.begrape.sbom;

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import it.team34.begrape.domain.SbomDocument;
import org.cyclonedx.Version;
import org.cyclonedx.exception.GeneratorException;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.License;
import org.cyclonedx.model.LicenseChoice;
import org.cyclonedx.model.Metadata;

import java.util.ArrayList;
import java.util.List;

/**
 * Conversione da {@link SbomDocument} a CycloneDX 1.7 JSON (rf-01_01, rnf-26).
 * Solo PURL, nome, versione, licenze e relazioni di dipendenza:
 * nessun autore, produttore o contatto (rnf-29).
 */
public final class SbomWriter {

    private SbomWriter() {
    }

    public static byte[] write(SbomDocument sbom) {
        Bom bom = new Bom();
        bom.setSerialNumber(null);

        List<Component> components = new ArrayList<>();

        for (String purl : sbom.purl()) {
            Component c = createComponent(purl, sbom.licenseOf(purl));

            if (sbom.project().filter(purl::equals).isPresent()) {
                Metadata metadata = new Metadata();
                metadata.setComponent(c);
                bom.setMetadata(metadata);
            } else {
                components.add(c);
            }
        }

        bom.setComponents(components);

        List<Dependency> edges = new ArrayList<>();

        for (String purl : sbom.purl()) {
            Dependency d = new Dependency(purl);

            for (String child : sbom.dependenciesOf(purl)) {
                d.addDependency(new Dependency(child));
            }

            edges.add(d);
        }

        bom.setDependencies(edges);

        try {
            return BomGeneratorFactory
                    .createJson(Version.VERSION_17, bom)
                    .toJsonBytes(true);
        } catch (GeneratorException e) {
            throw new IllegalStateException(
                    "Serializzazione CycloneDX non riuscita", e);
        }
    }

    private static Component createComponent(String purl, String license) {
        Component c = new Component();

        c.setType(Component.Type.LIBRARY);
        c.setBomRef(purl);
        c.setPurl(purl);

        try {
            PackageURL p = new PackageURL(purl);

            c.setGroup(p.getNamespace());
            c.setName(p.getName());
            c.setVersion(p.getVersion());

        } catch (MalformedPackageURLException e) {
            c.setName(purl);
        }

        if (license != null && !"NOASSERTION".equals(license)) {
            LicenseChoice choice = new LicenseChoice();
            // Ricostruisce le singole licenze del componente.
            for (String value : license.split("; ")) {
                License l = new License();
                l.setName(value);
                choice.addLicense(l);
            }

            c.setLicenses(choice);
        }

        return c;
    }
}
