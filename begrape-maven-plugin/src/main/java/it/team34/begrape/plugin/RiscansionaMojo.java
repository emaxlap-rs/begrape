package it.team34.begrape.plugin;

import it.team34.begrape.errori.BeGrapeException;
import it.team34.begrape.servizi.ServizioRiscansione;
import org.apache.maven.plugin.AbstractMojo;
import org.apache.maven.plugin.MojoExecutionException;
import org.apache.maven.plugins.annotations.Mojo;
import org.apache.maven.plugins.annotations.Parameter;

import java.nio.file.Path;
import java.util.Map;

/**
 * {@code begrape:riscansiona}: analizza con Grype tutti i componenti registrati e segnala le vulnerabilità nuove
 * (rf-14_01). Non richiede un progetto ed è non interattivo: adatto a cron e CI. Serve la chiave del segnalatore.
 */
@Mojo(name = "riscansiona", requiresProject = false, threadSafe = true)
public class RiscansionaMojo extends AbstractMojo {

    @Parameter(property = "begrape.urlNodo")
    String urlNodo;
    @Parameter(property = "begrape.indirizzoRegistro")
    String indirizzoRegistro;
    @Parameter(property = "begrape.percorsoGrype")
    String percorsoGrype;
    @Parameter(property = "begrape.timeoutSecondi")
    Integer timeoutSecondi;
    @Parameter(property = "begrape.fileChiaveSegnalatore")
    String fileChiaveSegnalatore;

    /** Iniettabile nei test; null → adattatori reali. */
    Fabbrica fabbrica;
    Map<String, String> ambiente = System.getenv();

    @Override
    public void execute() throws MojoExecutionException {
        try {
            Configurazione c = Configurazione.risolvi(new Configurazione.Grezza(null, urlNodo, indirizzoRegistro, true,
                    percorsoGrype, null, timeoutSecondi, null, fileChiaveSegnalatore), ambiente, Path.of("").toAbsolutePath());
            if (c.chiaveSegnalatore().isEmpty()) {
                throw new ParametroNonValidoException("begrape.fileChiaveSegnalatore", "la riscansione segnala al registro e richiede la chiave del segnalatore",
                        "indicare il file con -Dbegrape.fileChiaveSegnalatore=... o la variabile BEGRAPE_CHIAVE_SEGNALATORE");
            }
            Fabbrica f = fabbrica != null ? fabbrica : Fabbrica.reale(c);
            var registro = f.registro(c.chiaveSegnalatore());
            if (!registro.disponibile()) {
                throw new it.team34.begrape.errori.RegistroNonRaggiungibileException(c.urlNodo());
            }
            ServizioRiscansione.Riepilogo r = new ServizioRiscansione(registro, f.scanner(), getLog()::warn).esegui();
            getLog().info("BeGrape riscansione: " + r.componenti() + " componenti, " + r.nuoveSegnalazioni() + " nuove segnalazioni, "
                    + r.giaPresenti() + " già presenti, " + r.ignorate() + " ignorate, " + r.errori() + " errori");
        } catch (BeGrapeException e) {
            throw new MojoExecutionException("BeGrape: " + e.getMessage(), e);
        }
    }

}
