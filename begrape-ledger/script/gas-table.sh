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
riproducibili. Valori in gas di esecuzione (`vm.lastFrameGas()`), **senza** il costo intrinseco della transazione
(21.000 + calldata); ogni misura parte da un registro appena distribuito.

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
    printf "| %s | %d | %d | %s | %s (%d) | %s (%d) | %s | %d |\n", $1,$2,$3,fmt($4),fmt($5),$6,fmt($7),$8,fmt($9),$10 }' "$CSV"
echo
awk -F, 'function fmt(n,s){s=sprintf("%d",n);while(s~/[0-9][0-9][0-9][0-9]/)sub(/[0-9][0-9][0-9](\.|$)/,".&",s);return s} $1=="stella_gruppo" {
    printf "Confronto con la misura del gruppo (progetto con 100 dipendenze dirette, 101 componenti):\n\n"
    printf "| | misura del gruppo | questa misura | questa misura + 21.000 per tx |\n|---|---:|---:|---:|\n"
    printf "| 101 transazioni singole | 8.956.275 | %s | %s |\n", fmt($5), fmt($5 + 21000*$6)
    printf "| lotto unico | 6.324.240 | %s | %s |\n", fmt($4), fmt($4 + 21000) }' "$CSV"
cat <<'CODA'

## Commento

- **Registrazione** cresce in modo lineare con componenti e archi. La stima usata dalla libreria per formare i lotti
  (53.000 + 91.000 × dipendenze per componente) resta sempre **sopra** il valore misurato (catena da 200: stima
  28,7 M, misura 24,3 M; dag da 200: stima 60 M, misura 39,4 M), quindi i lotti formati con la stima non superano
  la soglia di 15 M; il limite della transazione si prende comunque da `eth_estimateGas` × 1,2.
- Un **lotto unico** oltre i 30 M del limite di blocco (dag da 200) non sarebbe inviabile: la libreria divide in lotti
  sotto i 15 M e al più 50 componenti. Spezzare in lotti costa pochissimo in più (stessa scrittura, qualche accesso a
  freddo e una transazione in più).
- **Interrogazione**: costo proporzionale ai nodi della chiusura (circa 5.700 gas per nodo nella catena, circa 8.400–9.700 nel dag); è gratuito per chi
  legge, perché le `view` non vanno sulla catena. Nel dag la chiusura della cima contiene solo i nodi raggiungibili.
- **Propagazione**: lineare nel numero di dipendenti transitivi (circa 8.000–13.000 gas per alert), con un solo
  evento per componente anche nel dag con molti percorsi. Con 200 componenti resta sotto i 3 M: la propagazione in
  un'unica transazione regge ordini di grandezza in più rispetto ai grafi del prototipo.
- **Confronto con il gruppo**: il rapporto tra lotto unico e transazioni singole è simile (gruppo 0,71; qui 0,68
  aggiungendo il costo intrinseco). Il valore assoluto è più alto perché il contratto attuale emette nell'evento
  anche licenza e riferimento della SBOM (`sbomRef`, aggiunto per rf-06_05), controlla le dipendenze duplicate con
  la memoria transitoria e i purl del benchmark sono più lunghi.
CODA
} >"$MD"
echo "scritto $MD"
