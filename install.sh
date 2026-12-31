#!/usr/bin/env bash
# Installa i pacchetti di BeGrape scelti da una lista numerata; uninstall.sh li rimuove.
# Le domande e i controlli vengono prima di ogni modifica.

set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/scripts/packages.sh"
cd "$ROOT"

choose installare

daemon=""
if chosen 3; then
    echo "Il demone si può installare come:"
    echo "  1) immagine Docker, da avviare con docker/run.sh daemon"
    echo "  2) jar, da avviare con il comando begrape-daemon (richiede Java); comprende la riga di comando begrape"
    read -r -p "Metodo: " method || true
    case "$method" in
        1) daemon=docker ;;
        2) daemon=jar ;;
        *) fail "Il metodo scelto non è valido" "indicare 1 oppure 2" ;;
    esac
fi

if chosen 4 || [ "$daemon" = docker ]; then require_docker; fi
if chosen 1 || chosen 2 || [ "$daemon" = jar ]; then
    # le versioni le controlla la build, prima di installare qualcosa (maven-enforcer-plugin)
    mvn -v >/dev/null 2>&1 ||
        fail "Maven o il JDK non sono disponibili" "installare JDK 21 o successivo e Maven 3.9 o successivo"
fi

grype=false
if chosen 2 && ! command -v grype >/dev/null && [ ! -x "$BIN/grype" ]; then
    echo "Grype non è installato: senza, il plugin usa solo le vulnerabilità presenti nel registro."
    if ask "Scaricarlo da anchore.io e installarlo in $BIN?"; then
        command -v curl >/dev/null || fail "Il comando curl non è disponibile" "installarlo e riprovare"
        grype=true
    fi
fi

build() { # argomenti di Maven
    mvn -B -q -DskipTests -Djacoco.skip=true "$@" </dev/null ||
        fail "La compilazione non è riuscita" "correggere l'errore indicato da Maven e riprovare"
}

modules=()
if chosen 1; then modules+=(begrape-core); fi
if chosen 2; then modules+=(begrape-maven-plugin); fi
if [ ${#modules[@]} -gt 0 ]; then
    echo "Compilazione e installazione di ${modules[*]} (la prima volta può richiedere alcuni minuti)"
    build install -am -pl "$(IFS=,; echo "${modules[*]}")"
fi

if [ "$daemon" = jar ]; then
    echo "Compilazione e installazione del demone"
    # package e non install: il jar contiene già la libreria e in ~/.m2 non serve nulla
    build package -am -pl begrape-daemon
    mkdir -p "$DAEMON_DIR" "$BIN"
    cp begrape-daemon/target/begrape-daemon.jar "$DAEMON_DIR/"
    cat >"$BIN/begrape-daemon" <<'LAUNCHER'
#!/bin/sh
exec java -jar "$HOME/.local/share/begrape/begrape-daemon.jar" "$@"
LAUNCHER
    # il jar del demone contiene anche la riga di comando, con tutte le dipendenze
    cat >"$BIN/begrape" <<'LAUNCHER'
#!/bin/sh
exec java -cp "$HOME/.local/share/begrape/begrape-daemon.jar" it.team34.begrape.cli.BeGrapeCli "$@"
LAUNCHER
    chmod +x "$BIN/begrape-daemon" "$BIN/begrape"
elif [ "$daemon" = docker ]; then
    echo "Creazione dell'immagine begrape-daemon"
    compose build daemon </dev/null
fi

if $grype; then
    # la stessa versione delle immagini Docker del progetto
    version="$(sed -n 's|^FROM anchore/grype:\([^ ]*\).*|\1|p' docker/Dockerfile)"
    echo "Installazione di Grype $version"
    mkdir -p "$BIN"
    curl -sSfL https://get.anchore.io/grype | sh -s -- -b "$BIN" "$version" ||
        fail "Grype non è stato installato" "controllare la connessione e riprovare"
fi

if chosen 4; then
    echo "Avvio dei servizi"
    docker/run.sh start </dev/null || fail "I servizi non sono partiti" "correggere l'errore indicato sopra e lanciare docker/run.sh start"
fi

echo
echo "Installazione completata."
if chosen 2; then
    version="$(sed -n '/<version>/{s|.*<version>\(.*\)</version>.*|\1|p;q}' pom.xml)"
    cat <<SNIPPET

Plugin: aggiungere questo blocco a <build><plugins> nel pom.xml del progetto, poi eseguire mvn verify.

    <plugin>
        <groupId>it.team34.begrape</groupId>
        <artifactId>begrape-maven-plugin</artifactId>
        <version>$version</version>
        <executions>
            <execution>
                <goals><goal>verify</goal></goals>
            </execution>
        </executions>
    </plugin>

Prima della prima verifica scaricare la base dati di Grype con: grype db update
SNIPPET
    chosen 4 || echo "Senza registro attivo la build fallisce: installare i servizi, oppure usare -Dbegrape.failIfRegistryUnreachable=false"
fi
if [ -n "$daemon" ]; then
    echo
    echo "Demone: indicare i componenti da osservare in un file come $ROOT/begrape-daemon/daemon.properties, poi avviarlo con:"
    if [ "$daemon" = jar ]; then
        echo "    begrape-daemon --config FILE"
        echo "Riga di comando: begrape status|verify|report|withdraw, per esempio begrape status 'PURL'"
    else
        echo "    BEGRAPE_DAEMON_CONFIG=FILE $ROOT/docker/run.sh daemon"
    fi
fi
if chosen 4; then
    echo
    echo "Servizi: attivi, ripartono insieme a Docker. Si controllano con $ROOT/docker/run.sh start|status|stop|reset"
    echo "Per registrare componenti serve un account con il ruolo adatto: $ROOT/docker/create-account.sh registrant NOME"
fi
if [[ ":$PATH:" != *":$BIN:"* ]] && { $grype || [ "$daemon" = jar ]; }; then
    echo
    echo "La cartella $BIN non è nel PATH. Azione: aggiungerla, per esempio con export PATH=\"\$HOME/.local/bin:\$PATH\" in ~/.bashrc"
fi
