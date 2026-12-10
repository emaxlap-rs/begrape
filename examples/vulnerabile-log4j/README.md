# vulnerabile-log4j

Progetto di prova **deliberatamente vulnerabile**: dipende da `log4j-core` 2.14.1 (Log4Shell, CVE-2021-44228).
Serve a dimostrare che `mvn verify` fallisce con soglia `high` (criterio UN-02). Non va mai pubblicato né
distribuito (rnf-30): `maven.deploy.skip` e `maven.install.skip` sono attivi.

Con `-Dlog4j.version=2.17.1` lo stesso progetto non ha vulnerabilità ≥ high e la build passa.
