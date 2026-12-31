#!/usr/bin/env bash
# Parti comuni a install.sh, uninstall.sh e scripts/accounts.sh, che lo caricano con source.

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="$HOME/.local/bin"
DAEMON_DIR="$HOME/.local/share/begrape"
KEYS="$HOME/.config/begrape" # chiavi degli account creati con docker/create-account.sh

fail() { # causa azione
    echo "$1. Azione: $2" >&2
    exit 1
}

# Legge i numeri dei pacchetti; una risposta non valida ferma lo script prima di ogni modifica.
choose() { # verbo
    echo "Pacchetti di BeGrape:"
    echo "  1) Libreria (begrape-core)"
    echo "  2) Plugin Maven (comprende la libreria)"
    echo "  3) Demone di notifica"
    echo "  4) Servizi locali: registro su Anvil e IPFS, con Docker"
    read -r -p "Pacchetti da $1 (numeri separati da spazio, oppure \"tutti\"): " CHOSEN || true
    if [ "$CHOSEN" = tutti ]; then CHOSEN="1 2 3 4"; fi
    [[ "$CHOSEN" =~ ^\ *[1-4](\ +[1-4])*\ *$ ]] || fail "La scelta non è valida" "indicare uno o più numeri da 1 a 4, per esempio 2 4"
}

chosen() { [[ " $CHOSEN " == *" $1 "* ]]; }

# Solo una risposta affermativa vale come sì: Invio e fine dell'input valgono come no.
ask() { # domanda
    local answer
    read -r -p "$1 [s/N] " answer || true
    [[ "$answer" =~ ^[sSyY] ]]
}

# -p prevale su COMPOSE_PROJECT_NAME, che nell'ambiente dell'utente può indicare un altro progetto
compose() { docker compose -p begrape -f "$ROOT/docker-compose.yml" --profile services --profile daemon "$@"; }

docker_ready() { docker info >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; }

require_docker() {
    docker_ready ||
        fail "Docker non è disponibile" "installare Docker con il plugin Compose, avviarne il servizio e riprovare"
}
