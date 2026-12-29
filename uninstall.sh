#!/usr/bin/env bash
# Rimuove i pacchetti di BeGrape scelti da una lista numerata, senza toccare ciò che può servire ad altri progetti.
# Le domande e i controlli vengono prima di ogni modifica.

set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/scripts/packages.sh"
cd "$ROOT"

choose disinstallare

plugin=false library=false daemon=false services=false dev_image=false grype=false grype_db=false

if chosen 1 || chosen 2; then
    # il repository locale può essere altrove, per esempio con settings.xml o MAVEN_OPTS
    repository="$(mvn -q help:evaluate -Dexpression=settings.localRepository -DforceStdout </dev/null 2>/dev/null)" ||
        repository="$HOME/.m2/repository"
    group="$repository/it/team34/begrape"
    if chosen 2; then plugin=true; fi
    if chosen 1; then library=true; fi
    if $library && ! $plugin && [ -d "$group/begrape-maven-plugin" ]; then
        fail "La libreria serve al plugin, che è ancora installato" "scegliere anche il plugin (1 2)"
    fi
    if $plugin && ! $library && [ -d "$group/begrape-core" ] &&
        ask "Senza il plugin la libreria potrebbe non servire più. Rimuovere anche la libreria?"; then library=true; fi
fi

if chosen 3; then daemon=true; fi
if chosen 4; then
    echo "Il registro e le SBOM archiviate su IPFS verranno eliminati per sempre."
    if ask "Continuare?"; then services=true; else echo "I servizi non verranno toccati."; fi
fi

docker=false
if { $daemon || $services; } && command -v docker >/dev/null; then
    require_docker
    docker=true
fi
if $docker && $services && docker image inspect begrape-dev >/dev/null 2>&1 &&
    ask "Eliminare anche begrape-dev, l'immagine per sviluppare BeGrape?"; then dev_image=true; fi

if $plugin && [ -x "$BIN/grype" ] && ask "Rimuovere anche Grype da $BIN?"; then
    grype=true
    grype_cache="${XDG_CACHE_HOME:-$HOME/.cache}/grype"
    # la base dati serve a qualunque Grype: si propone solo se non ne resta un altro
    if [ -d "$grype_cache" ] && [ -z "$(type -aP grype | grep -vxF "$BIN/grype")" ] &&
        ask "Eliminare anche la sua base dati in $grype_cache?"; then grype_db=true; fi
fi

if $library; then
    # tutto il gruppo: libreria, POM padre e progetti di esempio installati dalla demo
    rm -rf "$group"
elif $plugin; then
    # i metadati del gruppo contengono solo il prefisso del plugin
    rm -rf "$group/begrape-maven-plugin" "$group/maven-metadata-local.xml"
fi
if $library || $plugin; then
    rmdir "$repository/it/team34" "$repository/it" 2>/dev/null || true
    echo "Pacchetti Maven rimossi da $repository"
fi

remove_image() { # servizio: elimina anche le build precedenti, rimaste senza nome
    if docker image inspect "begrape-$1" >/dev/null 2>&1; then docker image rm "begrape-$1" >/dev/null; fi
    docker image prune --force --filter label=com.docker.compose.project=begrape \
        --filter "label=com.docker.compose.service=$1" >/dev/null
}

# I servizi e il demone in Docker si gestiscono con gli script del clone. Se Docker non risponde, nel dubbio si conserva.
clone_in_use() {
    local volumes
    command -v docker >/dev/null || return 1
    volumes="$(docker volume ls -q --filter label=com.docker.compose.project=begrape 2>/dev/null)" || return 0
    [ -n "$volumes" ] || docker image inspect begrape-daemon >/dev/null 2>&1
}

if $services && $docker; then
    docker/run.sh reset
    echo "Servizi rimossi"
fi
if $daemon; then
    rm -rf "$DAEMON_DIR" "$BIN/begrape-daemon"
    if $docker; then
        docker compose -f docker-compose.yml --profile services --profile daemon rm --stop --force daemon
        remove_image daemon
    fi
    echo "Demone rimosso"
fi
if $dev_image; then remove_image dev; fi

if $grype; then rm -f "$BIN/grype"; fi
if $grype_db; then rm -rf "$grype_cache"; fi

echo
echo "Disinstallazione completata."
if $docker; then
    external=()
    for image in $(sed -nE 's/^(FROM|[[:space:]]+image:) ([^ ]+[:/][^ ]+).*/\2/p' docker-compose.yml docker/Dockerfile* | sort -u); do
        if docker image inspect "$image" >/dev/null 2>&1; then external+=("$image"); fi
    done
    # avviare il demone in Docker avvia anche Anvil
    if [ -n "$(docker volume ls -q --filter label=com.docker.compose.project=begrape)" ]; then
        echo "Restano i servizi locali con i loro dati: per rimuoverli rilanciare uninstall.sh e scegliere 4."
    elif [ ${#external[@]} -gt 0 ]; then
        echo "Restano le immagini di terze parti usate da BeGrape. Se non servono ad altri progetti si eliminano con:"
        echo "    docker image rm ${external[*]}"
    fi
fi
if clone_in_use; then
    echo "Conservare la cartella $ROOT finché ci sono i servizi o il demone in Docker: contiene gli script per gestirli e rimuoverli."
else
    echo "Resta la cartella di BeGrape, con i file compilati e la cache. Per eliminarla:"
    echo "    rm -rf $(printf %q "$ROOT")"
fi
