#!/usr/bin/env bash
# Demo completa di BeGrape (§9.2). Locale: avvia Anvil e IPFS. Docker: se BEGRAPE_URL_NODO è impostata usa i
# servizi già attivi (docker/esegui.sh demo). A ogni passo stampa atteso e ottenuto; esce ≠ 0 al primo scostamento.
set -uo pipefail

RADICE="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$RADICE/demo/out"
rm -rf "$OUT" && mkdir -p "$OUT/archivio"
cd "$RADICE"

# Mnemonico pubblico e documentato di Anvil: gli account valgono solo sulla rete locale. Le chiavi si derivano qui
# e passano solo per variabili d'ambiente, mai su file.
MNEMONICO="test test test test test test test test test test test junk"
CHIAVE_ADMIN="$(cast wallet private-key "$MNEMONICO" 0)"
CHIAVE_REGISTRANTE="$(cast wallet private-key "$MNEMONICO" 1)"
CHIAVE_SEGNALATORE="$(cast wallet private-key "$MNEMONICO" 2)"

GRUPPO="pkg:maven/it.team34.begrape.esempi"
D="$GRUPPO/livello-d@1.0.0?type=jar"
C="$GRUPPO/livello-c@1.0.0?type=jar"
B="$GRUPPO/livello-b@1.0.0?type=jar"
A="$GRUPPO/app-a@1.0.0?type=jar"
CVE="CVE-2026-99999"

PROCESSI=()
CONTENITORE_IPFS=""
termina() {
    for p in "${PROCESSI[@]}"; do kill "$p" 2>/dev/null; done
    [ -n "$CONTENITORE_IPFS" ] && docker stop "$CONTENITORE_IPFS" >/dev/null 2>&1
}
trap termina EXIT

passo() { echo; echo "== Passo $1: $2"; }
controlla() { # descrizione atteso ottenuto
    echo "   $1 — atteso: $2 | ottenuto: $3"
    if [ "$2" != "$3" ]; then
        echo "   SCOSTAMENTO: la demo si interrompe (log in $OUT)"
        exit 1
    fi
}
esito_build() { # file-di-log comando...
    local log="$1"; shift
    if "$@" >"$log" 2>&1; then echo SUCCESSO; else echo FALLITA; fi
}
contiene() { grep -qF -- "$2" "$1" && echo si || echo no; }
strumento() { java -cp "$RADICE/begrape-daemon/target/begrape-daemon.jar" it.team34.begrape.cli.StrumentoBeGrape "$@"; }

# ---------------------------------------------------------------------------------------------------------------
passo 1 "nodo, IPFS, deploy del registro e ruoli"
if [ -n "${BEGRAPE_URL_NODO:-}" ]; then
    echo "   servizi già attivi: $BEGRAPE_URL_NODO, ${BEGRAPE_URL_IPFS:-}"
else
    export BEGRAPE_URL_NODO="http://127.0.0.1:8545"
    if cast chain-id --rpc-url "$BEGRAPE_URL_NODO" >/dev/null 2>&1; then
        echo "   La porta 8545 è già occupata. Azione: fermare il nodo esistente (docker/esegui.sh ferma) e rilanciare"
        exit 1
    fi
    anvil --port 8545 --chain-id 31337 --silent & PROCESSI+=($!)
    for _ in $(seq 50); do cast chain-id --rpc-url "$BEGRAPE_URL_NODO" >/dev/null 2>&1 && break; sleep 0.2; done
    export BEGRAPE_URL_IPFS="${BEGRAPE_URL_IPFS:-http://127.0.0.1:5001}"
    if ! curl -sf -X POST "$BEGRAPE_URL_IPFS/api/v0/version" >/dev/null; then
        if command -v ipfs >/dev/null; then
            ipfs daemon >"$OUT/ipfs.log" 2>&1 & PROCESSI+=($!)
        else
            CONTENITORE_IPFS=$(docker run --rm -d -p 127.0.0.1:5001:5001 ipfs/kubo:v0.43.2) || {
                echo "   IPFS non disponibile. Azione: installare Kubo o Docker"; exit 1; }
        fi
        for _ in $(seq 60); do curl -sf -X POST "$BEGRAPE_URL_IPFS/api/v0/version" >/dev/null && break; sleep 1; done
    fi
fi
controlla "chainId del nodo" "31337" "$(cast chain-id --rpc-url "$BEGRAPE_URL_NODO")"
controlla "IPFS risponde" "si" "$(curl -sf -X POST "$BEGRAPE_URL_IPFS/api/v0/version" >/dev/null && echo si || echo no)"

echo "   build di libreria, plugin e demone (mvn install, senza test)"
mvn -B -q install -DskipTests -Djacoco.skip=true >"$OUT/build.log" 2>&1 || { echo "   build fallita, vedi $OUT/build.log"; exit 1; }

( cd src/smart-contract && forge script script/Deploy.s.sol --rpc-url "$BEGRAPE_URL_NODO" --broadcast \
    --private-key "$CHIAVE_ADMIN" >"$OUT/deploy.log" 2>&1 )
INDIRIZZO=$(grep -oE 'BeGrapeLedger: 0x[0-9a-fA-F]{40}' "$OUT/deploy.log" | awk '{print $2}')
controlla "indirizzo del registro" "0x5FbDB2315678afecb367f032d93F642f64180aa3" "$INDIRIZZO"
export BEGRAPE_INDIRIZZO_REGISTRO="$INDIRIZZO"
( cd src/smart-contract && BEGRAPE_REGISTRANTE=$(cast wallet address --private-key "$CHIAVE_REGISTRANTE") \
    BEGRAPE_SEGNALATORE=$(cast wallet address --private-key "$CHIAVE_SEGNALATORE") \
    forge script script/ConcediRuoli.s.sol --rpc-url "$BEGRAPE_URL_NODO" --broadcast --private-key "$CHIAVE_ADMIN" \
    >"$OUT/ruoli.log" 2>&1 )
rm -rf src/smart-contract/broadcast
controlla "ruoli concessi" "si" "$(contiene "$OUT/ruoli.log" "ONCHAIN EXECUTION COMPLETE")"

# ---------------------------------------------------------------------------------------------------------------
passo 2 "mvn install di livello-d, livello-c, livello-b, app-a con la chiave del registrante"
for p in livello-d livello-c livello-b; do
    controlla "build di $p" "SUCCESSO" "$(BEGRAPE_CHIAVE_REGISTRANTE="$CHIAVE_REGISTRANTE" esito_build "$OUT/$p.log" \
        mvn -B install -f "examples/$p/pom.xml")"
done
# app-a archivia la SBOM su file system per poterla alterare al passo 8 (ArchivioFileSystem)
controlla "build di app-a" "SUCCESSO" "$(BEGRAPE_CHIAVE_REGISTRANTE="$CHIAVE_REGISTRANTE" esito_build "$OUT/app-a.log" \
    mvn -B install -f examples/app-a/pom.xml "-Dbegrape.urlIpfs=file://$OUT/archivio")"
for p in "$D" "$C" "$B" "$A"; do
    controlla "stato di ${p#$GRUPPO/}" "INTEGRO" "$(strumento stato "$p" | head -1)"
done
controlla "grafo registrato (dipendenze di app-a)" "si" "$(strumento stato "$A" >/dev/null && contiene "$OUT/app-a.log" "progetto $A registrato")"

# ---------------------------------------------------------------------------------------------------------------
passo 3 "avvio del demone che osserva la catena"
cat >"$OUT/demone.properties" <<PROPRIETA
purl.osservati=$A,$B,$C,$D
canale=log
log.file=$OUT/alert.jsonl
PROPRIETA
java -jar begrape-daemon/target/begrape-daemon.jar --config "$OUT/demone.properties" 2>"$OUT/demone.err" & PROCESSI+=($!)
for _ in $(seq 50); do grep -q "in ascolto" "$OUT/demone.err" 2>/dev/null && break; sleep 0.2; done
controlla "demone in ascolto" "si" "$(contiene "$OUT/demone.err" "in ascolto")"
sleep 1

# ---------------------------------------------------------------------------------------------------------------
passo 4 "il segnalatore segnala $CVE (critical) su livello-d"
controlla "segnalazione" "SEGNALATA $CVE su $D" "$(BEGRAPE_CHIAVE_SEGNALATORE="$CHIAVE_SEGNALATORE" strumento segnala "$D" "$CVE" critical)"

# ---------------------------------------------------------------------------------------------------------------
passo 5 "il demone riceve un alert per d, c, b, a (UN-03)"
for _ in $(seq 40); do [ "$(wc -l <"$OUT/alert.jsonl" 2>/dev/null || echo 0)" -ge 4 ] && break; sleep 0.5; done
controlla "alert ricevuti" "4" "$(wc -l <"$OUT/alert.jsonl" | tr -d ' ')"
for p in "$D" "$C" "$B" "$A"; do
    controlla "alert per ${p#$GRUPPO/}" "1" "$(grep -cF "\"colpito\":\"$p\"" "$OUT/alert.jsonl")"
done

# ---------------------------------------------------------------------------------------------------------------
passo 6 "ricostruzione di app-a: fallisce per il registro, con il percorso"
controlla "build di app-a" "FALLITA" "$(esito_build "$OUT/app-a-2.log" mvn -B verify -f examples/app-a/pom.xml)"
controlla "percorso nel report" "si" "$(contiene "$OUT/app-a-2.log" "percorso: $A → $B → $C → $D")"

# ---------------------------------------------------------------------------------------------------------------
passo 7 "ritiro della segnalazione e nuova build di app-a"
controlla "ritiro" "RITIRATA $CVE su $D" "$(BEGRAPE_CHIAVE_SEGNALATORE="$CHIAVE_SEGNALATORE" strumento ritira "$D" "$CVE")"
controlla "build di app-a" "SUCCESSO" "$(esito_build "$OUT/app-a-3.log" mvn -B verify -f examples/app-a/pom.xml)"

# ---------------------------------------------------------------------------------------------------------------
passo 8 "verifica di integrità di app-a (UN-05)"
controlla "SBOM integra" "CONFORME" "$(strumento verifica "$A" | awk '{print $1}')"
FILE_SBOM=$(ls "$OUT"/archivio/*.json | head -1)
printf 'X' | dd of="$FILE_SBOM" bs=1 seek=0 conv=notrunc status=none
controlla "SBOM alterata di un byte" "NON_CONFORME" "$(strumento verifica "$A" | awk '{print $1}')"

# ---------------------------------------------------------------------------------------------------------------
passo 9 "build di vulnerabile-log4j: fallisce con Log4Shell (UN-02)"
controlla "build di vulnerabile-log4j" "FALLITA" "$(esito_build "$OUT/log4j.log" mvn -B verify -f examples/vulnerabile-log4j/pom.xml)"
controlla "CVE-2021-44228 critical su log4j-core" "si" \
    "$(grep -F "CVE-2021-44228" "$OUT/log4j.log" | grep -F "critical" | grep -qF "log4j-core" && echo si || echo no)"

echo
echo "Demo completata: tutti i passi corrispondono all'atteso."
