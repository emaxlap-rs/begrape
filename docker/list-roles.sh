#!/usr/bin/env bash
# Elenca gli account che hanno oggi ciascun ruolo, con il nome se la chiave è stata creata su questo computer.

set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../scripts/accounts.sh"

[ $# -eq 0 ] || usage ""

require_services
for role in registrant reporter; do
    has_role "$role" "$ADMIN" || true # ferma lo script se il registro non risponde: senza eventi l'elenco sarebbe vuoto
    granted="$(on_chain logs --from-block 0 --address "$REGISTRY" \
        "RoleGranted(bytes32 indexed,address indexed,address indexed)" "$(role_id "$role")")"
    echo "Ruolo di ${ROLE_NAME[$role]} ($role):"
    none=true
    # il secondo parametro dell'evento è l'account; chi ha perso il ruolo compare ancora negli eventi
    for address in $(sed -n 's/.*param1: //p' <<<"$granted" | sort -u); do
        has_role "$role" "$address" || continue
        none=false
        file="$(find "$KEYS" -maxdepth 1 -name "*-$address.key" 2>/dev/null | head -n 1)" || true
        name="$(basename "$file" "-$address.key")"
        echo "  $address  ${name:-(nome non disponibile)}"
    done
    if $none; then echo "  nessun account"; fi
done
