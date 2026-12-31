#!/usr/bin/env bash
# Crea un account pronto all'uso: chiave in un file, ETH di prova e ruolo.
# Il nome del file conserva fuori dalla catena a chi appartiene l'indirizzo (rf-12_04).

set -euo pipefail

source "$(dirname "${BASH_SOURCE[0]}")/../scripts/accounts.sh"

{ [ $# -eq 2 ] && is_role "$1"; } || usage "registrant|reporter NOME"
role="$1" name="$2"
[[ "$name" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] ||
    fail "Il nome non è valido" "usare fino a 64 lettere non accentate, cifre, punti, trattini e trattini bassi, iniziando con una lettera o una cifra"
existing="$(find "$KEYS" -maxdepth 1 -name "$name-0x$(printf '?%.0s' {1..40}).key" 2>/dev/null || true)"
[ -z "$existing" ] || fail "Il nome $name è già usato da $existing" \
    "scegliere un altro nome, oppure dare un altro ruolo allo stesso account con docker/grant-role.sh"

require_admin
wallet="$(on_chain wallet new --json)"
address="$(sed -nE 's/.*"address": *"(0x[0-9a-fA-F]{40})".*/\1/p' <<<"$wallet")"
key="$(sed -nE 's/.*"private_key": *"(0x[0-9a-fA-F]{64})".*/\1/p' <<<"$wallet")"
[ -n "$address" ] && [ -n "$key" ] || fail "La creazione della chiave non è riuscita" "controllare i servizi con docker/run.sh status"

# La chiave si salva prima di dare fondi e ruolo: un account che può scrivere non deve restare senza chiave.
file="$KEYS/$name-$address.key"
(umask 077 && mkdir -p "$KEYS" && echo "$key" >"$file") ||
    fail "La chiave non si può salvare in $KEYS" "controllare i permessi della cartella e lo spazio su disco"
echo "Chiave privata salvata in $file"

"$ROOT/docker/fund-account.sh" "$address" ||
    fail "L'account non ha né fondi né ruolo" "eseguire docker/fund-account.sh $address e docker/grant-role.sh $role $address"
"$ROOT/docker/grant-role.sh" "$role" "$address" ||
    fail "L'account ha i fondi ma non il ruolo" "eseguire docker/grant-role.sh $role $address"

echo
echo "Per usare l'account con il plugin:"
echo "    mvn verify -Dbegrape.${role}KeyFile=$(printf %q "$file")"
