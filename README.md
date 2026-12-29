# BeGrape
Un sistema decentralizzato per la gestione delle Software Bill Of Materials (SBOM) basato su blockchain implementato come libreria per Java.
Ispirato da [BC-SBOM](https://doi.org/10.23919/ICACT63878.2025.10936765).

# Installazione
Su Linux e WSL2 servono JDK 21 e Maven 3.9 (o successivi) per libreria, plugin e demone come jar, e Docker con il plugin Compose per i servizi e per il demone in container.

```bash
git clone https://github.com/emaxlap-rs/begrape.git
begrape/install.sh
```

Lo script chiede quali pacchetti installare (per esempio `2 4`, oppure `tutti`):

1. **Libreria**: `begrape-core` nel repository locale di Maven.
2. **Plugin Maven**: comprende la libreria. Se manca Grype, lo script propone di installarlo in `~/.local/bin`.
3. **Demone di notifica**: come immagine Docker oppure come jar, con il comando `begrape-daemon`.
4. **Servizi locali**: il registro su Anvil e IPFS, in Docker.

Con il plugin (2) e i servizi (4) basta aggiungere questo blocco a `<build><plugins>` nel `pom.xml` del proprio progetto ed eseguire `mvn verify`:

```xml
<plugin>
    <groupId>it.team34.begrape</groupId>
    <artifactId>begrape-maven-plugin</artifactId>
    <version>1.0.0</version>
    <executions>
        <execution>
            <goals><goal>verify</goal></goals>
        </execution>
    </executions>
</plugin>
```

Prima della prima verifica conviene scaricare la base dati delle vulnerabilità con `grype db update`. Il plugin parte in sola lettura: per registrare componenti e segnalare vulnerabilità servono un account con il ruolo adatto e la sua chiave.

## Servizi locali
Dopo un riavvio del PC i servizi ripartono insieme a Docker, a meno che siano stati fermati.

| Comando | Effetto |
|---|---|
| `docker/run.sh start` | avvia registro e IPFS; se la catena è vuota, distribuisce il registro |
| `docker/run.sh status` | mostra lo stato dei container |
| `docker/run.sh stop` | ferma i servizi e conserva i dati |
| `docker/run.sh reset` | ferma i servizi ed **elimina per sempre** registro e SBOM |

## Disinstallazione
```bash
begrape/uninstall.sh
```

Lo script chiede quali pacchetti rimuovere e chiede conferma prima di eliminare i dati. Non tocca ciò che può servire ad altri progetti, come le immagini Docker di terze parti, ma alla fine indica come eliminarle.

Per rimuovere i servizi, Docker deve essere attivo. Se qualcosa non si può rimuovere o verificare, lo script lo elenca e termina con un codice diverso da 0. La cartella del clone va conservata finché ci sono i servizi o il demone in Docker, perché contiene gli script per gestirli.

# Riferimenti
A. Song, E. Seo and H. Kim, "BC-SBOM: Blockchain-based SBOM Management System," 2025 27th International Conference on Advanced Communications Technology (ICACT), Pyeong Chang, Korea, Republic of, 2025, pp. 169-174, doi: 10.23919/ICACT63878.2025.10936765.
