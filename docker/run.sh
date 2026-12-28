#!/usr/bin/env bash
# Unico entrypoint per eseguire BeGrape solo con Docker.
# I container vengono eseguiti come utente host: target/, out/ e la cache non appartengono mai a root.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
HOST_USER="$(id -u):$(id -g)"
MNEMONIC="test test test test test test test test test test test junk"

compose() { docker compose -f "$ROOT/docker-compose.yml" "$@"; }

# esegue un comando bash nel container dev; le opzioni aggiuntive di "run" vanno prima del comando
dev() {
    local cmd="${*: -1}"
    local options=("${@:1:$#-1}")
    mkdir -p .docker-cache/home .docker-cache/grype .docker-cache/m2
    compose --profile tools run --rm --no-deps --user "$HOST_USER" "${options[@]}" dev bash -c "$cmd"
}

# Anvil appena avviato (così il registry ottiene l'indirizzo predefinito) e IPFS
services() {
    compose --profile services up -d --wait --force-recreate anvil
    compose --profile services up -d --wait ipfs
}

with_services=(-e BEGRAPE_NODE_URL=http://anvil:8545 -e BEGRAPE_IPFS_URL=http://ipfs:5001)

deploy='cd begrape-ledger && forge script script/Deploy.s.sol --rpc-url "$BEGRAPE_NODE_URL" --broadcast \
    --private-key "$(cast wallet private-key "'"$MNEMONIC"'" 0)" | grep BeGrapeLedger: && rm -rf broadcast && cd ..'

# percentuale di righe coperte per modulo, dal report CSV di JaCoCo (rnf-19)
line_coverage='for m in begrape-core begrape-maven-plugin begrape-daemon; do awk -F, -v m="$m" \
    "NR > 1 { missed += \$8; covered += \$9 } END { printf \"Copertura righe %s: %.1f%%\n\", m, 100 * covered / (missed + covered) }" \
    "$m/target/site/jacoco/jacoco.csv" && echo "  dettaglio: $m/target/site/jacoco/index.html"; done'

# predefinito di BeGrape: primo deploy dell'account 0 su un Anvil appena avviato
REGISTRY_ADDRESS="${BEGRAPE_REGISTRY_ADDRESS:-0x5FbDB2315678afecb367f032d93F642f64180aa3}"

# avvia Anvil senza ricrearlo, per non perdere la catena in uso, ed esegue il deploy solo se il registro manca
registry() {
    compose --profile services up -d --wait anvil
    # un indirizzo scelto dall'utente indica un registro esistente: un nuovo deploy finirebbe altrove
    if [ -n "${BEGRAPE_REGISTRY_ADDRESS:-}" ]; then local deploy=false; fi
    local code='code="$(cast code '"$REGISTRY_ADDRESS"' --rpc-url "$BEGRAPE_NODE_URL")"'
    dev "${with_services[@]}" "$code && if [ \"\$code\" = 0x ]; then $deploy && $code; fi && [ \"\$code\" != 0x ]" || {
        echo "Il registro non è disponibile all'indirizzo $REGISTRY_ADDRESS. Azione: eseguire docker/run.sh stop" \
            "e riprovare, oppure indicare in BEGRAPE_REGISTRY_ADDRESS l'indirizzo di un registro esistente" >&2
        exit 1
    }
}

# Docker Desktop crea una cartella al posto del file mancante anche con create_host_path: false
check_daemon_config() {
    local config="${BEGRAPE_DAEMON_CONFIG:-./begrape-daemon/daemon.properties}"
    if [ ! -f "$config" ]; then
        echo "Il file di configurazione del demone $config non esiste o non è un file. Azione: indicare in BEGRAPE_DAEMON_CONFIG" \
            "il percorso di un file esistente" >&2
        exit 1
    fi
}

# termina con il codice d'uscita del demone: "compose up" restituisce 0 anche se il container è fallito
exit_as_daemon() {
    local state
    state="$(compose --profile services --profile daemon ps -a --format '{{.State}} {{.ExitCode}}' daemon)" || state=""
    if [[ ! "$state" =~ ^exited\ ([0-9]+)$ ]]; then
        echo "Il codice d'uscita del demone non è disponibile: il container è stato rimosso o è ancora attivo." \
            "Azione: controllare con docker ps -a e riavviare con docker/run.sh daemon" >&2
        exit 1
    fi
    exit "${BASH_REMATCH[1]}"
}

# Demo in un progetto Compose separato, senza porte sull'host: i servizi già attivi e i loro dati restano intatti.
# Anvil lo avvia demo.sh nel container dev; alla fine si eliminano soltanto container e rete di questa esecuzione.
demo() {
    export COMPOSE_PROJECT_NAME="begrape-demo-$$"
    trap 'compose --profile services --profile tools down --remove-orphans --volumes --timeout 5 >/dev/null 2>&1 ||
        echo "Pulizia non riuscita. Azione: eseguire docker compose -p $COMPOSE_PROJECT_NAME down --remove-orphans" >&2' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM HUP
    compose --profile services run -d --rm --use-aliases ipfs daemon --migrate=true --offline >/dev/null
    dev "bash demo/demo.sh --docker"
}

case "${1:-}" in
    images)
        compose --profile services --profile tools --profile daemon build dev daemon
        ;;
    grype-db)
        dev "grype db update && grype db status"
        ;;
    test)
        # l'immagine contiene anvil: se manca, i test devono fallire invece di essere saltati
        dev -e BEGRAPE_REQUIRE_ANVIL=true "cd begrape-ledger && forge build && forge test --no-match-contract GasBenchmark && cd .. && mvn -B clean verify"
        ;;
    it)
        services
        dev "${with_services[@]}" "$deploy && mvn -B verify -Pit"
        ;;
    coverage)
        # clean: altrimenti si sommerebbe la copertura dei test di integrazione eseguiti prima
        dev "cd begrape-ledger && forge coverage --report summary --no-match-contract GasBenchmark && cd .. && mvn -B clean verify && $line_coverage"
        ;;
    gas)
        dev "mkdir -p docs/gas && cd begrape-ledger && forge test --match-contract GasBenchmark -vv && bash script/gas-table.sh"
        ;;
    demo)
        demo
        ;;
    daemon)
        check_daemon_config
        registry
        # in primo piano: gli alert compaiono qui, Ctrl+C ferma il demone
        compose --profile services --profile daemon up daemon
        exit_as_daemon
        ;;
    stop)
        compose --profile services --profile tools --profile daemon down
        ;;
    *)
        echo "Uso: docker/run.sh images|grype-db|test|it|coverage|gas|demo|daemon|stop" >&2
        exit 64
        ;;
esac
