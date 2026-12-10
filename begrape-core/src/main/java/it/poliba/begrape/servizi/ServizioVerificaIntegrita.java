package it.poliba.begrape.servizi;

import it.poliba.begrape.dominio.Componente;
import it.poliba.begrape.dominio.EsitoVerifica;
import it.poliba.begrape.dominio.Purl;
import it.poliba.begrape.dominio.RisultatoVerifica;
import it.poliba.begrape.errori.BeGrapeException;
import it.poliba.begrape.porte.ArchivioSbom;
import it.poliba.begrape.porte.ClientRegistro;
import it.poliba.begrape.sbom.Impronta;

import java.util.Optional;

/** Verifica di integrità della SBOM archiviata (rf-11_01, rf-11_02). */
public class ServizioVerificaIntegrita {

    private final ClientRegistro registro;
    private final ArchivioSbom archivio;

    public ServizioVerificaIntegrita(ClientRegistro registro, ArchivioSbom archivio) {
        this.registro = registro;
        this.archivio = archivio;
    }

    public RisultatoVerifica verifica(String purl) {
        Optional<Componente> c = registro.componente(Purl.canonico(purl));
        if (c.isEmpty()) {
            return new RisultatoVerifica(EsitoVerifica.NON_VERIFICABILE, Optional.empty(), Optional.empty(),
                    Optional.empty(), "componente non registrato");
        }
        Componente comp = c.get();
        if (comp.hashSbom().isEmpty() || comp.riferimentoSbom().isEmpty()) {
            return new RisultatoVerifica(EsitoVerifica.NON_VERIFICABILE, Optional.of(comp.dataRegistrazione()),
                    comp.hashSbom(), Optional.empty(), "componente registrato senza SBOM propria");
        }
        byte[] file;
        try {
            file = archivio.recupera(comp.riferimentoSbom().get());
        } catch (BeGrapeException e) {
            return new RisultatoVerifica(EsitoVerifica.NON_VERIFICABILE, Optional.of(comp.dataRegistrazione()),
                    comp.hashSbom(), Optional.empty(), "SBOM non recuperabile: " + e.getMessage());
        }
        String calcolato = Impronta.sha256(file);
        boolean uguale = calcolato.equalsIgnoreCase(comp.hashSbom().get());
        return new RisultatoVerifica(uguale ? EsitoVerifica.CONFORME : EsitoVerifica.NON_CONFORME,
                Optional.of(comp.dataRegistrazione()), comp.hashSbom(), Optional.of(calcolato),
                uguale ? "hash coincidente" : "la SBOM archiviata è stata alterata");
    }
}
