#!/usr/bin/env bash
# Rigenera il wrapper web3j di BeGrapeLedger in begrape-core (da eseguire dopo ogni modifica al contratto).
set -euo pipefail
radice="$(cd "$(dirname "$0")/../../.." && pwd)"
cd "$radice/src/smart-contract"
forge build
forge inspect BeGrapeLedger abi --json > out/BeGrapeLedger.abi
forge inspect BeGrapeLedger bytecode | tr -d "\n" > out/BeGrapeLedger.bin
cd "$radice"
mvn -B -q -pl begrape-core -Pwrapper exec:java
