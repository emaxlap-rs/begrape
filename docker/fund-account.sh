#!/usr/bin/env bash
# Trasferisce a un account ETH di prova dell'amministratore: senza fondi non può scrivere nel registro.

set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../scripts/accounts.sh"

[ $# -eq 1 ] || [ $# -eq 2 ] || usage "INDIRIZZO [ETH]"
amount="${2:-10}"
[[ "$amount" =~ ^[0-9]{1,9}(\.[0-9]{1,18})?$ && "$amount" =~ [1-9] ]] ||
    fail "La quantità di ETH non è valida" "indicare un numero maggiore di 0, per esempio 10 oppure 0.5"

require_services
check_address "$1"
send "$ADDRESS" --value "${amount}ether" ||
    fail "Il trasferimento non è riuscito" "correggere l'errore indicato sopra e riprovare"
echo "Trasferiti $amount ETH di prova a $ADDRESS"
