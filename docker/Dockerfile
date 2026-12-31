# Immagine begrape-dev: JDK 21, Maven 3.9, Foundry (forge, cast, anvil) e Grype per build, test e demo.
# Nessun sorgente nell'immagine: il repository è montato su /workspace. Tag fissati (niente latest).

FROM ghcr.io/foundry-rs/foundry:v1.10.1 AS foundry
FROM anchore/grype:v0.122.1 AS grype

FROM maven:3.9.16-eclipse-temurin-21-noble
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=foundry /usr/local/bin/forge /usr/local/bin/cast /usr/local/bin/anvil /usr/local/bin/
# la build dell'immagine fallisce se un binario non si avvia (ad esempio a causa di una libc incompatibile)
RUN forge --version && anvil --version && cast --version && grype version
# l'entrypoint dell'immagine Maven scrive su /root: non serve con --user
ENTRYPOINT []
WORKDIR /workspace