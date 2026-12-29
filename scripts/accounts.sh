#!/usr/bin/env bash
# Parti comuni agli script di docker/ per account e ruoli, che lo caricano con source. Agiscono solo sui servizi locali.

source "$(dirname "${BASH_SOURCE[0]}")/packages.sh"

# Account 0 di Anvil: distribuisce il registro, quindi ne è l'amministratore. Anvil firma per lui: la chiave non serve.
ADMIN=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
REGISTRY="${BEGRAPE_REGISTRY_ADDRESS:-0x5FbDB2315678afecb367f032d93F642f64180aa3}"

declare -A ROLE_NAME=([registrant]=registrante [reporter]=segnalatore)

usage() { # argomenti
    echo "Uso: docker/$(basename "$0") $1" >&2
    exit 64
}

is_role() { [[ "$1" =~ ^(registrant|reporter)$ ]]; }

on_chain() { compose exec -T -e ETH_RPC_URL=http://127.0.0.1:8545 anvil cast "$@" </dev/null; }

send() { on_chain send --unlocked --from "$ADMIN" "$@" >/dev/null; }

role_id() { on_chain call "$REGISTRY" "${1^^}_ROLE()(bytes32)"; } # ruolo

require_services() {
    require_docker
    on_chain chain-id >/dev/null 2>&1 || fail "I servizi locali non sono attivi" "avviarli con docker/run.sh start"
}

# Un registro che non risponde ferma lo script: non deve sembrare un account senza ruolo.
has_role() { # ruolo indirizzo
    local id answer
    { id="$(role_id "$1")" && answer="$(on_chain call "$REGISTRY" "hasRole(bytes32,address)(bool)" "$id" "$2")"; } 2>/dev/null ||
        fail "Il registro non è disponibile all'indirizzo $REGISTRY" \
            "controllare BEGRAPE_REGISTRY_ADDRESS, oppure lanciare docker/run.sh start"
    [ "$answer" = true ]
}

require_admin() {
    require_services
    has_role default_admin "$ADMIN" || fail "L'account 0 di Anvil non è l'amministratore del registro $REGISTRY" \
        "usare il registro distribuito da docker/run.sh start"
}

# Mette in ADDRESS l'indirizzo in forma canonica. L'errore non riporta il valore: potrebbe essere una chiave.
check_address() { # indirizzo
    [[ "$1" =~ ^0x[0-9a-fA-F]{40}$ ]] || fail "L'indirizzo non è valido" "indicare 0x seguito da 40 cifre esadecimali"
    ADDRESS="$(on_chain to-check-sum-address "$1")"
    # le maiuscole rivelano gli errori di battitura (EIP-55), ma cast non le controlla
    local digits="${1#0x}"
    [ "$1" = "$ADDRESS" ] || [ "$digits" = "${digits,,}" ] || [ "$digits" = "${digits^^}" ] ||
        fail "L'indirizzo contiene un errore: maiuscole e minuscole non corrispondono" "copiarlo di nuovo per intero"
}
