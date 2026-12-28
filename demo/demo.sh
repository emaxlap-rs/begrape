#!/usr/bin/env bash
# Demo completa di BeGrape (UN-02, UN-03, UN-05): nove passi, ognuno con risultato atteso e ottenuto.
# Si ferma al primo scostamento con codice ≠ 0; restituisce 0 solo se tutti i passi corrispondono all'atteso.
# In locale: demo/demo.sh (IPFS da Kubo installato o da Docker). Solo con Docker: docker/run.sh demo.

set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/demo/out"
cd "$ROOT"

# il report del plugin contiene "→" e "≥": senza una codifica UTF-8 Maven li scriverebbe come "?"
export LC_ALL=C.UTF-8

# la demo usa solo servizi propri: nodo, registro, IPFS e chiavi dell'ambiente dell'utente non vengono mai usati
unset BEGRAPE_NODE_URL BEGRAPE_REGISTRY_ADDRESS BEGRAPE_IPFS_URL BEGRAPE_GRYPE_PATH \
    BEGRAPE_ADMIN_KEY BEGRAPE_REGISTRANT_KEY BEGRAPE_REPORTER_KEY

# --docker è riservato a docker/run.sh: usa il servizio ipfs del progetto Compose creato per la demo
case "$*" in
    "") ;;
    --docker) BEGRAPE_IPFS_URL="http://ipfs:5001" ;;
    *) echo "Argomenti non validi. Azione: usare demo/demo.sh senza argomenti oppure docker/run.sh demo" >&2; exit 64 ;;
esac

GROUP="pkg:maven/it.team34.begrape.examples"
A="$GROUP/app-a@1.0.0?type=jar"
B="$GROUP/level-b@1.0.0?type=jar"
C="$GROUP/level-c@1.0.0?type=jar"
D="$GROUP/level-d@1.0.0?type=jar"
LOG4J="pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar"
CVE="CVE-2026-99999" # identificativo di prova, non corrisponde a una vulnerabilità reale

PROCESSES=()

# ferma soltanto i processi e il container avviati da questa esecuzione
cleanup() {
    local code=$?
    trap - EXIT INT TERM HUP
    if [ ${#PROCESSES[@]} -gt 0 ]; then
        kill "${PROCESSES[@]}" 2>/dev/null || true
        wait "${PROCESSES[@]}" 2>/dev/null || true
    fi
    # il file esiste appena il container è creato, anche se l'avvio viene interrotto
    if [ -s "$OUT/ipfs.cid" ]; then
        docker rm --force --volumes "$(<"$OUT/ipfs.cid")" >/dev/null 2>&1 ||
            echo "Il container IPFS non è stato rimosso. Azione: eseguire docker rm -f $(<"$OUT/ipfs.cid")" >&2
        rm -f "$OUT/ipfs.cid"
    fi
    [ "$code" -eq 0 ] || echo "Demo interrotta con codice $code. Azione: consultare i log in $OUT" >&2
    exit "$code"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM HUP

step() { echo; echo "== Passo $1/9: $2"; }

fail() { # causa azione
    echo "   $1. Azione: $2" >&2
    exit 1
}

check() { # descrizione atteso ottenuto
    echo "   $1 — atteso: $2 | ottenuto: ${3:-(nessun risultato)}"
    [ "$2" = "$3" ] || fail "SCOSTAMENTO in \"$1\"" "controllare i log in $OUT"
}

contains() { if grep -qF -- "$2" "$1"; then echo sì; else echo no; fi; }

wait_until() { # secondi comando...
    local deadline=$((SECONDS + $1))
    shift
    until "$@"; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.2
    done
}

ipfs_ready() { curl -sf --max-time 5 -X POST "$BEGRAPE_IPFS_URL/api/v0/version" >/dev/null 2>&1; }

start_ipfs() {
    if command -v ipfs >/dev/null; then
        # nodo temporaneo: il profilo test usa porte libere e non contatta la rete pubblica
        export IPFS_PATH="$OUT/ipfs"
        ipfs init --profile=test >"$OUT/ipfs.log" 2>&1 || fail "Kubo non si inizializza" "consultare $OUT/ipfs.log"
        ipfs daemon --offline >>"$OUT/ipfs.log" 2>&1 &
        PROCESSES+=($!)
        wait_until 60 test -s "$IPFS_PATH/api" || fail "Kubo non si avvia" "consultare $OUT/ipfs.log"
        BEGRAPE_IPFS_URL="http://127.0.0.1:$(sed 's|.*/tcp/||' "$IPFS_PATH/api")"
    else
        docker run --rm -d --cidfile "$OUT/ipfs.cid" -p 127.0.0.1::5001 ipfs/kubo:v0.43.2 \
            daemon --migrate=true --offline >"$OUT/ipfs.log" 2>&1 ||
            fail "IPFS non è disponibile" "avviare Docker oppure installare Kubo (comando ipfs)"
        BEGRAPE_IPFS_URL="http://$(docker port "$(<"$OUT/ipfs.cid")" 5001/tcp)"
    fi
}

forge_script() { # script log: esegue uno script Foundry come amministratore, senza toccare begrape-ledger/broadcast
    (cd begrape-ledger && FOUNDRY_BROADCAST="$OUT/broadcast" forge script "script/$1" --rpc-url "$BEGRAPE_NODE_URL" \
        --broadcast --private-key "$ADMIN_KEY") >"$2" 2>&1 || fail "Lo script $1 non è riuscito" "consultare $2"
}

call() { cast call --rpc-url "$BEGRAPE_NODE_URL" "$BEGRAPE_REGISTRY_ADDRESS" "$@"; }

has_role() { # nome-del-ruolo indirizzo
    local role
    role="$(call "$1()(bytes32)")" && call "hasRole(bytes32,address)(bool)" "$role" "$2"
}

cli() { # comando argomenti...: l'output va in CLI_OUTPUT; un codice ≠ 0 è sempre un errore, mai un risultato
    CLI_OUTPUT="$(java -cp "$ROOT/begrape-daemon/target/begrape-daemon.jar" it.team34.begrape.cli.BeGrapeCli "$@" \
        2>"$OUT/cli.err")" || fail "Il comando $1 della CLI non è riuscito: $(<"$OUT/cli.err")" "correggere e rilanciare"
}

build() { # log atteso fase progetto [opzioni]
    local log="$OUT/$1.log" expected="$2" phase="$3" project="$4" actual=SUCCESSO scanned=no
    shift 4
    # i parametri espliciti prevalgono su quelli di settings.xml e MAVEN_ARGS, che potrebbero indicare servizi o chiavi reali
    mvn -B "$phase" -f "examples/$project/pom.xml" -Dbegrape.nodeUrl="$BEGRAPE_NODE_URL" \
        -Dbegrape.registryAddress="$BEGRAPE_REGISTRY_ADDRESS" -Dbegrape.ipfsUrl="$BEGRAPE_IPFS_URL" \
        -Dbegrape.registrantKeyFile= -Dbegrape.reporterKeyFile= -Dbegrape.grypePath=grype -Dbegrape.threshold=high \
        "$@" >"$log" 2>&1 || actual=FALLITA
    check "mvn $phase di $project" "$expected" "$actual"
    # senza scansione un successo non proverebbe nulla e un fallimento avrebbe un'altra causa
    # (versione e data: se Grype o la base dati mancano il plugin scrive "non disponibile" e prosegue)
    ! grep -qE 'Scanner: Grype [0-9][^ ]*, base dati del [0-9]' "$log" || scanned=sì
    check "scansione con Grype di $project" "sì" "$scanned"
}

json_field() { sed -n 's/.*"'"$1"'":"\([^"]*\)".*/\1/p' <<<"$2"; } # campo riga

alert_count() { grep -c '' "$OUT/alert.jsonl" 2>/dev/null || true; }
poll_count() { grep -c '^eth_getFilterChanges' "$OUT/anvil.log" || true; }
alerts_received() { [ "$(alert_count)" -ge 4 ]; }
polled_since() { [ "$(poll_count)" -ge $(($1 + 3)) ]; }

# ---------------------------------------------------------------------------------------------------------------------
step 1 "avvio dei servizi, deploy del registro e ruoli"
for tool in java mvn forge cast anvil grype curl; do
    command -v "$tool" >/dev/null || fail "Il comando $tool non è disponibile" "installarlo oppure usare docker/run.sh demo"
done
rm -rf "$OUT"
mkdir -p "$OUT/archive"

# Mnemonico pubblico di Anvil: gli account valgono solo sulla rete locale. Le chiavi restano in memoria e non sono
# esportate: le riceve, come variabile d'ambiente, solo il comando che deve firmare.
MNEMONIC="test test test test test test test test test test test junk"
ADMIN_KEY="$(cast wallet private-key "$MNEMONIC" 0)"
REGISTRANT_KEY="$(cast wallet private-key "$MNEMONIC" 1)"
REPORTER_KEY="$(cast wallet private-key "$MNEMONIC" 2)"

# Porta libera scelta dal sistema: un nodo già attivo non viene toccato. -v elenca le chiamate RPC, usate al passo 3;
# il filtro esclude le chiavi che Anvil stampa all'avvio.
anvil -v --port 0 --chain-id 31337 2>"$OUT/anvil.err" \
    > >(grep --line-buffered -E '^(Listening on|eth_)' >"$OUT/anvil.log") &
PROCESSES+=($!)
wait_until 30 grep -qs '^Listening on' "$OUT/anvil.log" || fail "Anvil non si avvia" "consultare $OUT/anvil.err"
export BEGRAPE_NODE_URL
BEGRAPE_NODE_URL="http://$(sed -n 's/^Listening on //p' "$OUT/anvil.log")"
check "chainId di Anvil" "31337" "$(cast chain-id --rpc-url "$BEGRAPE_NODE_URL")"

[ -n "${BEGRAPE_IPFS_URL:-}" ] || start_ipfs
export BEGRAPE_IPFS_URL
wait_until 60 ipfs_ready || true
check "IPFS risponde" "sì" "$(if ipfs_ready; then echo sì; else echo no; fi)"

echo "   compilazione di libreria, plugin e demone (mvn install, senza test)"
mvn -B install -DskipTests -Djacoco.skip=true >"$OUT/install.log" 2>&1 ||
    fail "La compilazione di BeGrape non è riuscita" "consultare $OUT/install.log"

# prima delle build: il plugin limita la durata della scansione e il primo scaricamento la supererebbe
echo "   aggiornamento della base dati di Grype (la prima volta può richiedere alcuni minuti)"
if ! grype db update >"$OUT/grype-db.log" 2>&1; then
    # lo stato è valido solo se la base dati è integra e non più vecchia del limite di Grype
    grype db status >>"$OUT/grype-db.log" 2>&1 ||
        fail "La base dati di Grype non è disponibile" "controllare la connessione e consultare $OUT/grype-db.log"
    echo "   aggiornamento non riuscito: si usa la base dati già presente, ancora valida"
fi

forge_script Deploy.s.sol "$OUT/deploy.log"
export BEGRAPE_REGISTRY_ADDRESS
BEGRAPE_REGISTRY_ADDRESS="$(sed -n 's/.*BeGrapeLedger: \(0x[0-9a-fA-F]\{40\}\).*/\1/p' "$OUT/deploy.log")"
check "indirizzo del registro" "0x5FbDB2315678afecb367f032d93F642f64180aa3" "$BEGRAPE_REGISTRY_ADDRESS"

REGISTRANT="$(cast wallet address --private-key "$REGISTRANT_KEY")"
REPORTER="$(cast wallet address --private-key "$REPORTER_KEY")"
BEGRAPE_REGISTRANT="$REGISTRANT" BEGRAPE_REPORTER="$REPORTER" forge_script GrantRoles.s.sol "$OUT/roles.log"
check "ruolo di registrante assegnato" "true" "$(has_role REGISTRANT_ROLE "$REGISTRANT")"
check "ruolo di segnalatore assegnato" "true" "$(has_role REPORTER_ROLE "$REPORTER")"

# ---------------------------------------------------------------------------------------------------------------------
step 2 "build e registrazione della catena app-a → level-b → level-c → level-d"
# la SBOM di app-a va su file system, per poterla alterare al passo 8; negli URL lo spazio si scrive %20
ARCHIVE_URL="file://${OUT// /%20}/archive"
for project in level-d level-c level-b app-a; do
    options=()
    [ "$project" != app-a ] || options=("-Dbegrape.ipfsUrl=$ARCHIVE_URL")
    BEGRAPE_REGISTRANT_KEY="$REGISTRANT_KEY" build "$project" SUCCESSO install "$project" "${options[@]}"
    check "$project registrato" "sì" \
        "$(contains "$OUT/$project.log" "BeGrape: progetto $GROUP/$project@1.0.0?type=jar registrato con SBOM ")"
done
check_edge() { # dipendente dipendenza: nel registro è l'unica dipendenza diretta
    local dependent dependency
    dependent="$(cast keccak "$1")"
    dependency="$(cast keccak "$2")"
    check "arco ${1#"$GROUP"/} → ${2#"$GROUP"/}" "[$dependency]" "$(call "getDependencies(bytes32)(bytes32[])" "$dependent")"
}
check_edge "$A" "$B"
check_edge "$B" "$C"
check_edge "$C" "$D"
for purl in "$D" "$C" "$B" "$A"; do
    cli status "$purl"
    check "stato di ${purl#"$GROUP"/}" "INTEGRO" "$CLI_OUTPUT"
done

# ---------------------------------------------------------------------------------------------------------------------
step 3 "avvio del demone che osserva la catena"
cat >"$OUT/daemon.properties" <<PROPERTIES
purl.watched=$A,$B,$C,$D
channel=log
log.file=$OUT/alert.jsonl
PROPERTIES
POLLS="$(poll_count)"
java -jar begrape-daemon/target/begrape-daemon.jar --config "$OUT/daemon.properties" >"$OUT/daemon.log" 2>"$OUT/daemon.err" &
PROCESSES+=($!)
wait_until 30 grep -qs "in ascolto" "$OUT/daemon.err" || true
check "demone avviato" "sì" "$(contains "$OUT/daemon.err" "in ascolto su $BEGRAPE_NODE_URL per 4 componenti, canale log")"
# il messaggio precede la creazione del filtro sul nodo: solo le interrogazioni periodiche provano che è in ascolto
check "demone in ascolto sul nodo" "sì" "$(if wait_until 30 polled_since "$POLLS"; then echo sì; else echo no; fi)"
check "alert prima della segnalazione" "0" "$(alert_count)"

# ---------------------------------------------------------------------------------------------------------------------
step 4 "segnalazione di $CVE con gravità critical su level-d"
BEGRAPE_REPORTER_KEY="$REPORTER_KEY" cli report "$D" "$CVE" critical
check "segnalazione" "SEGNALATA $CVE su $D" "$CLI_OUTPUT"

# ---------------------------------------------------------------------------------------------------------------------
step 5 "un alert per ciascun componente della catena (UN-03)"
wait_until 30 alerts_received || true
# altre interrogazioni del nodo, per accorgersi di eventuali alert in eccesso
wait_until 30 polled_since "$(poll_count)" || fail "Il demone non interroga più il nodo" "consultare $OUT/daemon.err"
check "alert ricevuti" "4" "$(alert_count)"
for purl in "$D" "$C" "$B" "$A"; do
    name="${purl#"$GROUP"/}"
    alert="$(grep -F "\"affected\":\"$purl\"" "$OUT/alert.jsonl" || true)"
    check "alert per $name" "1" "$(grep -c . <<<"$alert" || true)"
    check "alert per $name, origin" "$D" "$(json_field origin "$alert")"
    check "alert per $name, vulnerabilityId" "$CVE" "$(json_field vulnerabilityId "$alert")"
    check "alert per $name, severity" "critical" "$(json_field severity "$alert")"
done

# ---------------------------------------------------------------------------------------------------------------------
step 6 "nuova build di app-a: fallisce per la vulnerabilità di level-d"
build app-a-affected FALLITA verify app-a
# una riga oltre soglia per ogni componente della catena: nessun'altra vulnerabilità contribuisce al fallimento
check "causa del fallimento" "sì" "$(contains "$OUT/app-a-affected.log" \
    "build fallita, 4 vulnerabilità con gravità ≥ high: [$CVE su $A, $CVE su $B, $CVE su $C, $CVE su $D].")"
check "percorso app-a → level-b → level-c → level-d nel report" "sì" "$(contains "$OUT/app-a-affected.log" \
    "[critical  ] $CVE $A origine=registro da $D percorso: $A → $B → $C → $D")"

# ---------------------------------------------------------------------------------------------------------------------
step 7 "ritiro della segnalazione e nuova build di app-a"
BEGRAPE_REPORTER_KEY="$REPORTER_KEY" cli withdraw "$D" "$CVE"
check "ritiro" "RITIRATA $CVE su $D" "$CLI_OUTPUT"
build app-a-withdrawn SUCCESSO verify app-a
check "ritiro visibile nel report" "sì" "$(contains "$OUT/app-a-withdrawn.log" \
    "percorso: $A → $B → $C → $D (ritirata, non conta per la soglia)")"

# ---------------------------------------------------------------------------------------------------------------------
step 8 "verifica di integrità della SBOM di app-a (UN-05)"
# l'archivio dà a ogni file il nome del suo hash: quello nel registro indica con certezza la SBOM di app-a
SBOM_HASH="$(call "getComponent(bytes32)(address,uint40,bytes32)" "$(cast keccak "$A")" | sed -n '3s/^0x//p')"
SBOM="$OUT/archive/$SBOM_HASH.json"
check "SBOM registrata presente nell'archivio" "sì" "$(if [ -f "$SBOM" ]; then echo sì; else echo no; fi)"
BEGRAPE_IPFS_URL="$ARCHIVE_URL" cli verify "$A"
check "SBOM integra" "CONFORME" "${CLI_OUTPUT%% *}"
cp "$SBOM" "$OUT/original-sbom.json"
printf 'X' | dd of="$SBOM" bs=1 count=1 conv=notrunc status=none # il primo byte di un JSON è "{"
check "byte alterati" "1" "$(cmp -l "$OUT/original-sbom.json" "$SBOM" | grep -c '')"
BEGRAPE_IPFS_URL="$ARCHIVE_URL" cli verify "$A"
check "SBOM alterata" "NON_CONFORME" "${CLI_OUTPUT%% *}"

# ---------------------------------------------------------------------------------------------------------------------
step 9 "build di vulnerable-log4j: fallisce per Log4Shell (UN-02)"
build vulnerable-log4j FALLITA verify vulnerable-log4j
check "causa del fallimento" "sì" "$(contains "$OUT/vulnerable-log4j.log" "BeGrape: build fallita, ")"
check "CVE-2021-44228 critical su log4j-core 2.14.1" "sì" \
    "$(contains "$OUT/vulnerable-log4j.log" "[critical  ] CVE-2021-44228 $LOG4J origine=scanner")"

echo
echo "Demo completata: tutti i nove passi corrispondono all'atteso."
