#!/usr/bin/env bash
# Revoca a un account il ruolo di registrante o di segnalatore (rf-13_02). Le sue operazioni restano nel registro.

set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../scripts/accounts.sh"

{ [ $# -eq 2 ] && is_role "$1"; } || usage "registrant|reporter INDIRIZZO"

require_admin
check_address "$2"
# per il contratto sarebbe un successo, ma con un indirizzo sbagliato l'account vero conserverebbe il ruolo
has_role "$1" "$ADDRESS" ||
    fail "L'account $ADDRESS non ha il ruolo di ${ROLE_NAME[$1]}" "controllare l'indirizzo con docker/list-roles.sh"
send "$REGISTRY" "revokeRole(bytes32,address)" "$(role_id "$1")" "$ADDRESS" ||
    fail "La revoca non è riuscita" "correggere l'errore indicato sopra e riprovare"
echo "Revocato il ruolo di ${ROLE_NAME[$1]} a $ADDRESS"
