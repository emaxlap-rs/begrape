# level-b

Dipende da `level-c`.

Dalla radice del repository, dopo aver installato `level-d` e `level-c`, in quest'ordine:

```bash
mvn install -f examples/level-b/pom.xml
```

La build esegue `begrape:verify`, che richiede il registro attivo; senza registro aggiungere
`-Dbegrape.failIfRegistryUnreachable=false` per eseguire la sola scansione con Grype.

Progetto di prova della catena `level-d ← level-c ← level-b ← app-a`, destinata alla demo della #45, non ancora disponibile
(criteri UN-03 e UN-05). Solo locale: `maven.deploy.skip` è attivo e non va mai pubblicato (rnf-30).
