#!/usr/bin/env bash
# Unico punto d'ingresso per eseguire BeGrape con solo Docker (§3.1).
# I container girano con l'utente della macchina: target/, out/ e la cache non diventano di root.
set -euo pipefail

RADICE="$(cd "$(dirname "$0")/.." && pwd)"
cd "$RADICE"
UTENTE="$(id -u):$(id -g)"
MNEMONICO="test test test test test test test test test test test junk"

compose() { docker compose -f "$RADICE/docker-compose.yml" "$@"; }

# esegue un comando bash nel container di sviluppo; argomenti extra di "run" prima del comando
sviluppo() {
    local comando="${*: -1}"
    local opzioni=("${@:1:$#-1}")
    mkdir -p .docker-cache/home .docker-cache/grype .docker-cache/m2
    compose --profile strumenti run --rm --no-deps --user "$UTENTE" "${opzioni[@]}" sviluppo bash -c "$comando"
}

# Anvil appena avviato (così il registro finisce all'indirizzo predefinito) e IPFS
servizi() {
    compose --profile servizi up -d --wait --force-recreate anvil
    compose --profile servizi up -d --wait ipfs
}

con_servizi=(-e BEGRAPE_URL_NODO=http://anvil:8545 -e BEGRAPE_URL_IPFS=http://ipfs:5001)

deploy='cd src/smart-contract && forge script script/Deploy.s.sol --rpc-url "$BEGRAPE_URL_NODO" --broadcast \
    --private-key "$(cast wallet private-key "'"$MNEMONICO"'" 0)" | grep BeGrapeLedger: && rm -rf broadcast && cd ../..'

case "${1:-}" in
    immagini)
        compose --profile servizi --profile strumenti --profile demone build sviluppo demone
        ;;
    grype-db)
        sviluppo "grype db update && grype db status"
        ;;
    test)
        sviluppo "cd src/smart-contract && forge build && forge test && cd ../.. && mvn -B clean verify"
        ;;
    it)
        servizi
        sviluppo "${con_servizi[@]}" "$deploy && mvn -B verify -Pit"
        ;;
    copertura)
        sviluppo "cd src/smart-contract && forge coverage --report summary --no-match-contract GasBenchmark && cd ../.. && mvn -B verify jacoco:report \
            && for m in begrape-core begrape-maven-plugin begrape-daemon; do echo \"\$m: \$m/target/site/jacoco/index.html\"; done"
        ;;
    gas)
        sviluppo "cd src/smart-contract && forge test --match-contract GasBenchmark -vv && bash script/tabella-gas.sh"
        ;;
    demo)
        servizi
        sviluppo "${con_servizi[@]}" "demo/demo.sh"
        ;;
    demone)
        compose --profile servizi up -d --wait anvil
        compose --profile servizi --profile demone up demone
        ;;
    ferma)
        compose --profile servizi --profile strumenti --profile demone down
        ;;
    *)
        echo "Uso: docker/esegui.sh immagini|grype-db|test|it|copertura|gas|demo|demone|ferma" >&2
        exit 64
        ;;
esac
