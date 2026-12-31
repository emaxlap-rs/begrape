#!/usr/bin/env bash
# Rimuove i pacchetti di BeGrape scelti da una lista numerata, senza toccare ciò che può servire ad altri progetti.
# Le domande e i controlli vengono prima di ogni modifica.

set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/scripts/packages.sh"
cd "$ROOT"

choose disinstallare

plugin=false library=false daemon=false daemon_files=false services=false key_files=false dev_image=false grype=false grype_db=false
kept=""       # ciò che l'utente ha scelto di conservare
incomplete=() # ciò che non si è potuto rimuovere o verificare

docker=false
if docker_ready; then docker=true; fi
if chosen 4 && ! $docker; then
    fail "Docker non è disponibile: i servizi non si possono rimuovere e nulla è stato modificato" \
        "avviare Docker e riprovare, oppure rilanciare lo script senza scegliere 4"
fi

if chosen 1 || chosen 2; then
    # il repository locale può essere altrove, per esempio con settings.xml o MAVEN_OPTS
    repository_known=true
    repository="$(mvn -q help:evaluate -Dexpression=settings.localRepository -DforceStdout </dev/null 2>/dev/null)" || {
        repository_known=false
        repository="$HOME/.m2/repository"
    }
    group="$repository/it/team34/begrape"
    if chosen 2; then plugin=true; fi
    if chosen 1; then library=true; fi
    if $library && ! $plugin && [ -d "$group/begrape-maven-plugin" ]; then
        fail "La libreria serve al plugin, che è ancora installato" "scegliere anche il plugin (1 2)"
    fi
    if $plugin && ! $library && [ -d "$group/begrape-core" ] &&
        ask "Senza il plugin la libreria potrebbe non servire più. Rimuovere anche la libreria?"; then library=true; fi
fi

if chosen 3; then
    daemon=true
    others="$(find "$DAEMON_DIR" -mindepth 1 -maxdepth 1 ! -name begrape-daemon.jar 2>/dev/null || true)"
    if [ -n "$others" ]; then
        echo "Oltre al jar del demone ci sono altri file:"
        echo "$others"
        $docker || echo "Docker non è disponibile: se il demone è installato anche in Docker, questi file potrebbero servirgli."
        if ask "Eliminarli?"; then daemon_files=true; else kept="i file in $DAEMON_DIR"; fi
    fi
fi

if chosen 4; then
    echo "Il registro e le SBOM archiviate su IPFS verranno eliminati per sempre."
    if ask "Continuare?"; then services=true; else kept="i servizi${kept:+ e $kept}"; fi
fi
keys="$(find "$KEYS" -maxdepth 1 -type f -name '*-0x*.key' 2>/dev/null || true)"
if $services && [ -n "$keys" ]; then
    echo "Chiavi private degli account creati con docker/create-account.sh:"
    echo "$keys"
    if ask "Eliminarle per sempre?"; then key_files=true; else kept="${kept:+$kept e }i file delle chiavi in $KEYS"; fi
fi
if $services && docker image inspect begrape-dev >/dev/null 2>&1 &&
    ask "Eliminare anche begrape-dev, l'immagine per sviluppare BeGrape?"; then dev_image=true; fi

if $plugin && [ -x "$BIN/grype" ] && ask "Rimuovere anche Grype da $BIN?"; then
    grype=true
    grype_cache="${XDG_CACHE_HOME:-$HOME/.cache}/grype"
    # la base dati serve a qualunque Grype: si propone solo se non ne resta un altro
    if [ -d "$grype_cache" ] && [ -z "$(type -aP grype | grep -vxF "$BIN/grype")" ] &&
        ask "Eliminare anche la sua base dati in $grype_cache?"; then grype_db=true; fi
fi

if $library || $plugin; then
    # con la libreria tutto il gruppo: anche POM padre e progetti di esempio installati dalla demo
    packages=("$group")
    # i metadati del gruppo contengono solo il prefisso del plugin
    $library || packages=("$group/begrape-maven-plugin" "$group/maven-metadata-local.xml")
    if [ -d "${packages[0]}" ]; then
        rm -rf "${packages[@]}"
        rmdir "$repository/it/team34" "$repository/it" 2>/dev/null || true
        echo "Pacchetti Maven rimossi da $repository"
    elif $repository_known; then
        echo "Nessun pacchetto Maven da rimuovere in $repository"
    else
        incomplete+=("pacchetti Maven: non sono in $repository, e senza Maven non si può sapere se il repository locale è altrove. Azione: rendere disponibile il comando mvn e riprovare")
    fi
fi

remove_image() { # servizio: elimina anche le build precedenti, rimaste senza nome
    if docker image inspect "begrape-$1" >/dev/null 2>&1; then docker image rm "begrape-$1" >/dev/null; fi
    docker image prune --force --filter label=com.docker.compose.project=begrape \
        --filter "label=com.docker.compose.service=$1" >/dev/null
}

if $services; then
    if docker/run.sh reset; then
        echo "Servizi rimossi"
        if $key_files; then
            find "$KEYS" -maxdepth 1 -type f -name '*-0x*.key' -delete
            rmdir "$KEYS" 2>/dev/null || true
            echo "Chiavi degli account rimosse"
        fi
    else
        incomplete+=("servizi: vedere l'errore riportato sopra")
        # finché c'è la catena quegli account hanno ancora fondi e ruoli
        if $key_files; then incomplete+=("chiavi degli account in $KEYS: servono finché c'è il registro"); fi
    fi
fi
if $daemon; then
    if [ -e "$DAEMON_DIR/begrape-daemon.jar" ] || [ -e "$BIN/begrape-daemon" ] || [ -e "$BIN/begrape" ]; then
        rm -f "$DAEMON_DIR/begrape-daemon.jar" "$BIN/begrape-daemon" "$BIN/begrape"
        echo "Jar del demone e comando begrape rimossi"
    fi
    if $daemon_files; then rm -rf "$DAEMON_DIR"; else rmdir "$DAEMON_DIR" 2>/dev/null || true; fi
    if $docker; then
        compose rm --stop --force daemon
        remove_image daemon
        echo "Demone: in Docker non resta nulla"
    else
        incomplete+=("demone in Docker: Docker non è disponibile e non si può sapere se è installato. Azione: avviare Docker e riprovare scegliendo 3")
    fi
fi
if $dev_image; then remove_image dev; fi

if $grype; then rm -f "$BIN/grype"; fi
if $grype_db; then rm -rf "$grype_cache"; fi

# Che cosa resta in Docker: un errore qui ferma lo script prima che dichiari riuscita la disinstallazione
if $docker; then
    volumes="$(docker volume ls -q --filter label=com.docker.compose.project=begrape)"
    daemon_image="$(docker image ls -q begrape-daemon)"
fi

echo
if [ ${#incomplete[@]} -gt 0 ]; then
    echo "Disinstallazione incompleta. Non rimossi o non verificabili:" >&2
    printf '  - %s\n' "${incomplete[@]}" >&2
elif [ -n "$kept" ]; then
    echo "Disinstallazione completata, tranne $kept, conservati come richiesto."
else
    echo "Disinstallazione completata."
fi

if $docker && { $daemon || $services; }; then
    external=()
    for image in $(sed -nE 's/^(FROM|[[:space:]]+image:) ([^ ]+[:/][^ ]+).*/\2/p' docker-compose.yml docker/Dockerfile* | sort -u); do
        if docker image inspect "$image" >/dev/null 2>&1; then external+=("$image"); fi
    done
    # avviare il demone in Docker avvia anche Anvil
    if [ -n "$volumes" ]; then
        echo "Restano i servizi locali con i loro dati: per rimuoverli rilanciare uninstall.sh e scegliere 4."
    elif [ ${#external[@]} -gt 0 ]; then
        echo "Restano le immagini di terze parti usate da BeGrape. Se non servono ad altri progetti si eliminano con:"
        echo "    docker image rm ${external[*]}"
    fi
fi

# I servizi e il demone in Docker si gestiscono con gli script del clone: si può eliminare solo dopo averlo verificato
if ! $docker; then
    echo "Conservare la cartella $ROOT: senza Docker non si può verificare se i servizi o il demone sono installati, e contiene gli script per gestirli."
    echo "Non serve più soltanto se non sono mai stati installati in Docker."
elif [ -n "$volumes$daemon_image" ]; then
    echo "Conservare la cartella $ROOT finché ci sono i servizi o il demone in Docker: contiene gli script per gestirli e rimuoverli."
else
    echo "Resta la cartella di BeGrape, con i file compilati e la cache. Per eliminarla:"
    echo "    rm -rf $(printf %q "$ROOT")"
fi

[ ${#incomplete[@]} -eq 0 ]
