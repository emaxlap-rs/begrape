#!/usr/bin/env bash
# Genera docs/gas/misure.md da docs/gas/misure.csv (scritto da test/GasBenchmark.t.sol, rnf-34).
set -euo pipefail
cd "$(dirname "$0")/../.."
CSV=docs/gas/misure.csv
MD=docs/gas/misure.md
{
cat <<'TESTA'
# Misure del gas (rnf-34, contributo C4)

Generato da `begrape-ledger/script/gas-table.sh` a partire da `misure.csv`, prodotto da
`forge test --match-contract GasBenchmark` (oppure `docker/run.sh gas`). Grafi con seme fisso: le misure sono
riproducibili. Valori misurati con `vm.lastFrameGas()` e `isolate = true` (`foundry.toml`): ogni scrittura gira come
transazione isolata, **inclusi** il costo intrinseco (21.000 + calldata) e gli accessi a freddo; le chiamate `view`
sono misurate come esecuzione isolata con accessi a freddo. Ogni misura parte da un registro appena distribuito.

- **catena**: ogni componente dipende dal precedente (profondità massima).
- **dag**: da 1 a 5 dipendenze (media 3) verso componenti precedenti scelti a caso; tutti raggiungono il componente 0.
- **registrazione**: `registerBatch` con lotto unico e con lotti da 50 (somma delle transazioni).
- **interrogazione**: somma del gas delle `getDependencies` necessarie alla chiusura transitiva del componente in cima
  (chiamate `view`: gratuite fuori catena, qui misurate come costo di calcolo).
- **propagazione**: `report` sul componente 0, da cui dipendono tutti; un `Alert` per componente (verificato dal test).

| forma | componenti | archi | registrazione, lotto unico | registrazione, lotti da 50 (tx) | interrogazione (chiamate) | propagazione | alert |
|---|---:|---:|---:|---:|---:|---:|---:|
TESTA
awk -F, 'function fmt(n,s){s=sprintf("%d",n);while(s~/[0-9][0-9][0-9][0-9]/)sub(/[0-9][0-9][0-9](\.|$)/,".&",s);return s} NR>1 && $1!="stella_gruppo" {
    printf "| %s | %s | %s | %s | %s (%d) | %s (%d) | %s | %d |\n", $1,$2,$3,fmt($4),fmt($5),$6,fmt($7),$8,fmt($9),$10 }' "$CSV"
echo
awk -F, 'function fmt(n,s){s=sprintf("%d",n);while(s~/[0-9][0-9][0-9][0-9]/)sub(/[0-9][0-9][0-9](\.|$)/,".&",s);return s} $1=="stella_gruppo" {
    printf "Confronto con la misura del gruppo (progetto con 100 dipendenze dirette, 101 componenti):\n\n"
    printf "| | misura del gruppo | questa misura |\n|---|---:|---:|\n"
    printf "| 101 transazioni singole | 8.956.275 | %s |\n", fmt($5)
    printf "| lotto unico | 6.324.240 | %s |\n", fmt($4) }' "$CSV"
cat <<'CODA'

## Commento

- **Registrazione** cresce in modo lineare con componenti e archi. La stima usata dalla libreria per formare i lotti
  (145.000 + 91.000 × dipendenze per componente) resta sempre **sopra** il valore misurato (catena da 200: stima
  47,1 M, misura 37,7 M; dag da 200: stima 78,4 M, misura 52,8 M), quindi i lotti formati con la stima non superano
  la soglia di 15 M; il limite della transazione si prende comunque da `eth_estimateGas` × 1,2.
- Un **lotto unico** oltre i 30 M del limite di blocco (catena e dag da 200) non sarebbe inviabile: la libreria divide
  in lotti sotto i 15 M e al più 50 componenti. Spezzare in lotti costa pochissimo in più (stessa scrittura, qualche
  accesso a freddo e una transazione in più).
- **Interrogazione**: costo proporzionale ai nodi della chiusura (circa 5.700 gas per nodo nella catena, circa 8.400–9.700 nel dag); è gratuito per chi
  legge, perché le `view` non vanno sulla catena. Nel dag la chiusura della cima contiene solo i nodi raggiungibili.
- **Propagazione**: lineare nel numero di dipendenti transitivi (circa 18.000–23.000 gas per alert con 100 e 200
  componenti), con un solo evento per componente anche nel dag con molti percorsi. Ogni evento contiene i purl del
  componente e dell'origine e la gravità (`rf-08_04`). Con 200 componenti servono al più 4,5 M; una prova a parte sul
  dag da 1000 dà 23,0 M. La transazione si invia con la stima × 1,2: il limite di blocco di 30 M si raggiunge quindi
  con una stima di 25 M, cioè poco sotto i 1.100 componenti colpiti.
- **Confronto con il gruppo**: il lotto unico costa meno delle transazioni singole in entrambe le misure (rapporto:
  gruppo 0,71; qui 0,86, con il costo intrinseco già incluso da `isolate = true`). Il divario assoluto è di circa
  10,6 M. Circa 6,8 M vengono dal purl in storage (67.000 gas per componente), che serve all'evento `Alert` e pesa allo stesso modo
  nei due casi. Il resto (circa 3,8–3,9 M su 100 archi) è riconducibile soprattutto agli archi inversi `dependents`
  (`d.dependents.push(id)` in `BeGrapeLedger.sol`: nel caso a stella ogni nuovo arco porta `dependents.length` da `0` a
  `1` e scrive il primo elemento, cioè due scritture in storage da zero a non-zero per arco); incidono in misura minore
  i campi extra nell'evento (`license`, `sbomRef`) e i purl più lunghi del benchmark.
CODA
} >"$MD"
echo "scritto $MD"
