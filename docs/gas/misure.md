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
| catena | 10 | 9 | 1.824.206 | 1.824.206 (1) | 55.144 (10) | 285.542 | 10 |
| catena | 50 | 49 | 9.381.474 | 9.381.474 (1) | 285.664 (50) | 969.569 | 50 |
| catena | 100 | 99 | 18.828.104 | 18.854.767 (2) | 573.814 (100) | 1.824.682 | 100 |
| catena | 200 | 199 | 37.723.116 | 37.802.409 (4) | 1.150.114 (200) | 3.535.171 | 200 |
| dag | 10 | 22 | 2.411.835 | 2.411.835 (1) | 75.968 (9) | 323.379 | 10 |
| dag | 50 | 126 | 12.750.704 | 12.750.704 (1) | 301.851 (31) | 1.194.034 | 50 |
| dag | 100 | 265 | 26.083.799 | 26.363.138 (2) | 247.378 (27) | 2.309.182 | 100 |
| dag | 200 | 543 | 52.774.777 | 53.973.431 (4) | 241.615 (26) | 4.541.612 | 200 |

Confronto con la misura del gruppo (progetto con 100 dipendenze dirette, 101 componenti):

| | misura del gruppo | questa misura |
|---|---:|---:|
| 101 transazioni singole | 8.956.275 | 19.599.889 |
| lotto unico | 6.324.240 | 16.936.001 |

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
