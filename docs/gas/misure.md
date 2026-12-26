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
| catena | 10 | 9 | 1.153.146 | 1.153.146 (1) | 55.144 (10) | 193.635 | 10 |
| catena | 50 | 49 | 6.026.174 | 6.026.174 (1) | 285.664 (50) | 483.457 | 50 |
| catena | 100 | 99 | 12.117.504 | 12.144.167 (2) | 573.814 (100) | 845.814 | 100 |
| catena | 200 | 199 | 24.301.916 | 24.381.209 (4) | 1.150.114 (200) | 1.570.792 | 200 |
| dag | 10 | 22 | 1.740.775 | 1.740.775 (1) | 75.968 (9) | 231.505 | 10 |
| dag | 50 | 126 | 9.395.404 | 9.395.404 (1) | 301.851 (31) | 707.960 | 50 |
| dag | 100 | 265 | 19.373.199 | 19.652.538 (2) | 247.378 (27) | 1.330.358 | 100 |
| dag | 200 | 543 | 39.353.577 | 40.552.231 (4) | 241.615 (26) | 2.577.192 | 200 |

Confronto con la misura del gruppo (progetto con 100 dipendenze dirette, 101 componenti):

| | misura del gruppo | questa misura |
|---|---:|---:|
| 101 transazioni singole | 8.956.275 | 12.822.183 |
| lotto unico | 6.324.240 | 10.158.295 |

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
- **Confronto con il gruppo**: il rapporto tra lotto unico e transazioni singole è coerente (gruppo 0,71; qui 0,79,
  con il costo intrinseco già incluso da `isolate = true`). Il divario assoluto (circa 3,8–3,9 M su 100 archi) è
  riconducibile soprattutto agli archi inversi `dependents` (`d.dependents.push(id)` in `BeGrapeLedger.sol`: nel caso a
  stella ogni nuovo arco porta `dependents.length` da `0` a `1` e scrive il primo elemento, cioè due scritture in
  storage da zero a non-zero per arco); incidono in misura minore i campi extra nell'evento (`license`, `sbomRef`) e i
  purl più lunghi del benchmark.
