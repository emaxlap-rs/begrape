#!/usr/bin/env bash
# Concede a un account il ruolo di registrante o di segnalatore (rf-13_01).

set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../scripts/accounts.sh"

{ [ $# -eq 2 ] && is_role "$1"; } || usage "registrant|reporter INDIRIZZO"

require_admin
check_address "$2"
if has_role "$1" "$ADDRESS"; then
    echo "L'account $ADDRESS ha già il ruolo di ${ROLE_NAME[$1]}"
    exit
fi
send "$REGISTRY" "grantRole(bytes32,address)" "$(role_id "$1")" "$ADDRESS" ||
    fail "La concessione non è riuscita" "correggere l'errore indicato sopra e riprovare"
echo "Concesso il ruolo di ${ROLE_NAME[$1]} a $ADDRESS"
