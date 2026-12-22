#!/usr/bin/env bash
# Rigenera il wrapper web3j di BeGrapeLedger in begrape-core (da eseguire dopo ogni modifica al contratto).
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root/begrape-ledger"
forge build
forge inspect BeGrapeLedger abi --json > out/BeGrapeLedger.abi
forge inspect BeGrapeLedger bytecode | tr -d "\n" > out/BeGrapeLedger.bin
cd "$root"
mvn -B -q -pl begrape-core -Pwrapper exec:java
