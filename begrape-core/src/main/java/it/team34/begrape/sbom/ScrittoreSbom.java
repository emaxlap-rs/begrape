package it.team34.begrape.sbom;

import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import it.team34.begrape.dominio.DocumentoSbom;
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
 * {@link DocumentoSbom} → CycloneDX 1.7 JSON (rf-01_01, rnf-26). Solo purl, nome, versione, licenza e archi:
 * nessun autore, produttore o contatto (rnf-29).
 */
public final class ScrittoreSbom {

    private ScrittoreSbom() {
    }

    public static byte[] scrivi(DocumentoSbom sbom) {
        Bom bom = new Bom();
        bom.setSerialNumber(null);
        List<Component> componenti = new ArrayList<>();
        for (String purl : sbom.purl()) {
            Component c = componente(purl, sbom.licenzaDi(purl));
            if (sbom.progetto().filter(purl::equals).isPresent()) {
                Metadata m = new Metadata();
                m.setComponent(c);
                bom.setMetadata(m);
            } else {
                componenti.add(c);
            }
        }
        bom.setComponents(componenti);
        List<Dependency> archi = new ArrayList<>();
        for (String purl : sbom.purl()) {
            Dependency d = new Dependency(purl);
            for (String figlio : sbom.dipendenzeDi(purl)) {
                d.addDependency(new Dependency(figlio));
            }
            archi.add(d);
        }
        bom.setDependencies(archi);
        try {
            return BomGeneratorFactory.createJson(Version.VERSION_17, bom).toJsonBytes(true);
        } catch (GeneratorException e) {
            throw new IllegalStateException("Serializzazione CycloneDX non riuscita", e);
        }
    }

    private static Component componente(String purl, String licenza) {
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
        if (licenza != null && !"NOASSERTION".equals(licenza)) {
            LicenseChoice scelta = new LicenseChoice();
            License l = new License();
            l.setName(licenza);
            scelta.addLicense(l);
            c.setLicenses(scelta);
        }
        return c;
    }
}
