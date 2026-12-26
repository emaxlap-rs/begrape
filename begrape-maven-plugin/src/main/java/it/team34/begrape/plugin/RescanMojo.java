package it.team34.begrape.plugin;

import it.team34.begrape.errors.BeGrapeException;
import it.team34.begrape.errors.RegistryUnreachableException;
import it.team34.begrape.interfaces.RegistryClient;
import it.team34.begrape.service.RescanService;
import org.apache.maven.plugin.AbstractMojo;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugins.annotations.Mojo;
import org.apache.maven.plugins.annotations.Parameter;

import java.io.File;
import java.util.Map;

/**
 * {@code begrape:rescan}: analizza con Grype tutti i componenti registrati e segnala le vulnerabilità nuove
 * (rf-14_01). Non richiede un progetto ed è non interattivo: adatto a cron e CI. Serve la chiave del segnalatore.
 */
@Mojo(name = "rescan", requiresProject = false, threadSafe = true)
public class RescanMojo extends AbstractMojo {
    @Parameter(property = "begrape.nodeUrl")
    String nodeUrl;
    @Parameter(property = "begrape.registryAddress")
    String registryAddress;
    @Parameter(property = "begrape.grypePath")
    String grypePath;
    @Parameter(property = "begrape.timeoutSeconds")
    Integer timeoutSeconds;
    @Parameter(property = "begrape.reporterKeyFile")
    String reporterKeyFile;
    @Parameter(defaultValue = "${project.basedir}", readonly = true)
    File projectDir;

    AdapterFactory factory;
    Map<String, String> env = System.getenv();

    @Override
    public void execute() throws MojoExecutionException {
        try {
            PluginConfiguration config = PluginConfiguration.resolve(new PluginConfiguration.Raw(null, nodeUrl, registryAddress,
                    true, grypePath, null, timeoutSeconds, null, reporterKeyFile),
                    env, projectDir == null ? null : projectDir.toPath());

            if (config.reporterKey().isEmpty()) {
                throw new InvalidParameterException("begrape.reporterKeyFile", "la riscansione segnala al registro e richiede la chiave del segnalatore",
                        "indicare il percorso del file con -Dbegrape.reporterKeyFile=... o tramite la variabile d'ambiente BEGRAPE_REPORTER_KEY");
            }

            AdapterFactory f = factory != null ? factory : AdapterFactory.real(config);
            RegistryClient registryClient = f.registry(config.reporterKey());
            if (!registryClient.isAvailable()) {
                throw new RegistryUnreachableException(config.nodeUrl());
            }

            RescanService.Summary summary = new RescanService(registryClient, f.scanner(), getLog()::warn).run();

            getLog().info("BeGrape riscansione: " + summary.components() +
                    " componenti, " + summary.newReports() + " nuove segnalazioni, " + summary.alreadyPresent() + " già presenti, " +
                    summary.ignored() + " ignorate, " + summary.errors() + " errori");

            if (summary.components() == 0) {
                getLog().warn("Nessun componente registrato in " + config.registryAddress()
                        + ". Azione: controllare begrape.registryAddress / BEGRAPE_REGISTRY_ADDRESS");
            }

            if (summary.errors() > 0) {
                throw new BeGrapeException("Segnalazioni non riuscite: " + summary.errors() + " su " + (summary.newReports() + summary.errors()),
                        "correggere le cause indicate negli avvisi precedenti e rilanciare il goal: le segnalazioni già registrate non vengono ripetute");
            }
        } catch (BeGrapeException e) {
            throw new MojoExecutionException("BeGrape: " + e.getMessage(), e);
        }
    }
}
