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

case "${1:-}" in
    images)
        compose --profile tools build dev
        ;;
    grype-db)
        dev "grype db update && grype db status"
        ;;
    test)
        dev "cd begrape-ledger && forge build && forge test && cd .. && mvn -B clean verify"
        ;;
    it)
        services
        dev "${with_services[@]}" "$deploy && mvn -B verify -Pit"
        ;;
        coverage)
            dev "cd begrape-ledger && forge coverage --report summary --no-match-contract GasBenchmark && cd .. && mvn -B verify jacoco:report \
                && for m in begrape-core begrape-maven-plugin begrape-daemon; do echo \"\$m: \$m/target/site/jacoco/index.html\"; done"
            ;;
    stop)
        compose --profile services --profile tools down
        ;;
    *)
        echo "Uso: docker/run.sh images|grype-db|test|it|coverage|stop" >&2
        exit 64
        ;;
esac