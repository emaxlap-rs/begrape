package it.poliba.begrape.registro;

import io.reactivex.disposables.Disposable;
import it.poliba.begrape.dominio.Alert;
import it.poliba.begrape.dominio.Componente;
import it.poliba.begrape.dominio.Gravita;
import it.poliba.begrape.dominio.RichiestaRegistrazione;
import it.poliba.begrape.dominio.Ruolo;
import it.poliba.begrape.dominio.Segnalazione;
import it.poliba.begrape.errori.BeGrapeException;
import it.poliba.begrape.errori.CredenzialiMancantiException;
import it.poliba.begrape.errori.RegistroNonRaggiungibileException;
import it.poliba.begrape.errori.ReteNonConsentitaException;
import it.poliba.begrape.porte.AscoltatoreAlert;
import it.poliba.begrape.porte.ClientRegistro;
import it.poliba.begrape.porte.Sottoscrizione;
import it.poliba.begrape.registro.contratto.BeGrapeLedger;
import okhttp3.OkHttpClient;
import org.web3j.abi.EventEncoder;
import org.web3j.abi.FunctionReturnDecoder;
import org.web3j.abi.TypeReference;
import org.web3j.abi.datatypes.Type;
import org.web3j.abi.datatypes.Utf8String;
import org.web3j.abi.datatypes.generated.Uint8;
import org.web3j.crypto.Credentials;
import org.web3j.crypto.Hash;
import org.web3j.protocol.Web3j;
import org.web3j.protocol.core.DefaultBlockParameter;
import org.web3j.protocol.core.DefaultBlockParameterName;
import org.web3j.protocol.core.RemoteFunctionCall;
import org.web3j.protocol.core.Response;
import org.web3j.protocol.core.methods.request.EthFilter;
import org.web3j.protocol.core.methods.request.Transaction;
import org.web3j.protocol.core.methods.response.EthEstimateGas;
import org.web3j.protocol.core.methods.response.Log;
import org.web3j.protocol.core.methods.response.TransactionReceipt;
import org.web3j.protocol.exceptions.TransactionException;
import org.web3j.protocol.http.HttpService;
import org.web3j.tx.RawTransactionManager;
import org.web3j.tx.ReadonlyTransactionManager;
import org.web3j.tx.TransactionManager;
import org.web3j.tx.gas.ContractGasProvider;
import org.web3j.tx.response.PollingTransactionReceiptProcessor;
import org.web3j.utils.Numeric;

import java.io.IOException;
import java.math.BigInteger;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;

/**
 * Client del registro BeGrapeLedger con web3j. Purl, licenza e riferimento della SBOM si leggono dai log
 * {@code ComponentRegistered} (il contratto non li tiene in storage); le chiusure e la mappa id → purl stanno in cache
 * perché non cambiano, le segnalazioni no (§6.6).
 */
public class ClientRegistroWeb3j implements ClientRegistro, AutoCloseable {

    public static final long CHAIN_ID_ANVIL = 31337;
    static final long GAS_MASSIMO_LOTTO = 15_000_000;
    private static final String FIRMA_REGISTRAZIONE = EventEncoder.encode(BeGrapeLedger.COMPONENTREGISTERED_EVENT);
    private static final String FIRMA_ALERT = EventEncoder.encode(BeGrapeLedger.ALERT_EVENT);
    private static final String FIRMA_SEGNALAZIONE = EventEncoder.encode(BeGrapeLedger.VULNERABILITYREPORTED_EVENT);

    private final String url;
    private final String indirizzo;
    private final Optional<Credentials> credenziali;
    private final Web3j web3j;
    private final ScheduledExecutorService esecutore;
    private final BeGrapeLedger contratto;
    private final TransactionManager transazioni;
    private final GasStimato gas = new GasStimato();
    private final DecodificatoreErrori decodificatore = new DecodificatoreErrori(this::purlDaIdOppureId);

    /** Dati letti dall'evento di registrazione. */
    private record Registrazione(String purl, String licenza, String riferimento) {
    }

    private final Map<String, Registrazione> registrazioni = new ConcurrentHashMap<>();
    private final List<String> ordine = new ArrayList<>();
    private final Map<String, List<String>> dipendenze = new ConcurrentHashMap<>();
    private BigInteger prossimoBlocco = BigInteger.ZERO;
    private volatile boolean reteVerificata;

    public ClientRegistroWeb3j(String urlNodo, String indirizzoRegistro, Optional<Credentials> credenziali,
                               Duration timeout) {
        this.url = urlNodo;
        this.indirizzo = indirizzoRegistro;
        this.credenziali = credenziali;
        OkHttpClient http = new OkHttpClient.Builder().connectTimeout(timeout).readTimeout(timeout)
                .writeTimeout(timeout).build();
        this.esecutore = Executors.newScheduledThreadPool(2, r -> {
            Thread t = new Thread(r, "begrape-web3j");
            t.setDaemon(true);
            return t;
        });
        this.web3j = Web3j.build(new HttpService(urlNodo, http), 500, esecutore);
        TransactionManager tm = credenziali.<TransactionManager>map(c -> new RawTransactionManager(web3j, c,
                        CHAIN_ID_ANVIL, new PollingTransactionReceiptProcessor(web3j, 200, (int) (timeout.toMillis() / 200))))
                .orElseGet(() -> new ReadonlyTransactionManager(web3j, "0x0000000000000000000000000000000000000000"));
        this.transazioni = tm;
        this.contratto = BeGrapeLedger.load(indirizzoRegistro, web3j, tm, gas);
    }

    /** Distribuisce un nuovo registro (test, demo); restituisce l'indirizzo. */
    public static String distribuisci(String urlNodo, Credentials credenziali, Duration timeout) {
        try (var c = new ClientRegistroWeb3j(urlNodo, "0x0000000000000000000000000000000000000000",
                Optional.of(credenziali), timeout)) {
            c.verificaRete();
            String dati = BeGrapeLedger.BINARY;
            BigInteger stima = c.stima(Transaction.createContractTransaction(credenziali.getAddress(), null, null, dati));
            c.gas.imposta(stima);
            return BeGrapeLedger.deploy(c.web3j, c.transazioni, c.gas).send().getContractAddress();
        } catch (BeGrapeException e) {
            throw e;
        } catch (Exception e) {
            throw new BeGrapeException("Deploy del registro non riuscito: " + e.getMessage(),
                    "controllare che il nodo sia Anvil e che l'account abbia fondi", e);
        }
    }

    public String indirizzo() {
        return indirizzo;
    }

    // --- rete ---

    @Override
    public boolean disponibile() {
        try {
            verificaRete();
            return true;
        } catch (RegistroNonRaggiungibileException e) {
            return false;
        }
    }

    /** Controllo rnf-25 alla prima connessione. */
    void verificaRete() {
        if (reteVerificata) {
            return;
        }
        long chainId;
        try {
            chainId = web3j.ethChainId().send().getChainId().longValueExact();
        } catch (IOException | RuntimeException e) {
            throw new RegistroNonRaggiungibileException(url, e);
        }
        if (chainId != CHAIN_ID_ANVIL) {
            throw new ReteNonConsentitaException(chainId);
        }
        reteVerificata = true;
    }

    private <T> T leggi(RemoteFunctionCall<T> chiamata) {
        verificaRete();
        try {
            return chiamata.send();
        } catch (IOException e) {
            throw new RegistroNonRaggiungibileException(url, e);
        } catch (Exception e) {
            throw new BeGrapeException("Lettura dal registro " + indirizzo + " non riuscita: " + e.getMessage(),
                    "verificare che all'indirizzo ci sia BeGrapeLedger (begrape.indirizzoRegistro / BEGRAPE_INDIRIZZO_REGISTRO)", e);
        }
    }

    // --- id e log di registrazione ---

    static byte[] id(String purl) {
        return Hash.sha3(purl.getBytes(java.nio.charset.StandardCharsets.UTF_8));
    }

    private static String hex(byte[] b) {
        return Numeric.toHexString(b);
    }

    /** Legge i nuovi log ComponentRegistered dall'ultimo blocco letto. */
    private synchronized void aggiornaRegistrazioni() {
        verificaRete();
        try {
            BigInteger ultimo = web3j.ethBlockNumber().send().getBlockNumber();
            if (prossimoBlocco.compareTo(ultimo) > 0) {
                return; // nessun blocco nuovo
            }
            var filtro = new EthFilter(DefaultBlockParameter.valueOf(prossimoBlocco), DefaultBlockParameter.valueOf(ultimo), indirizzo)
                    .addSingleTopic(FIRMA_REGISTRAZIONE);
            var risposta = web3j.ethGetLogs(filtro).send();
            if (risposta.hasError()) {
                throw new IOException(risposta.getError().getMessage());
            }
            for (var r : risposta.getLogs()) {
                Log log = (Log) r.get();
                var ev = BeGrapeLedger.getComponentRegisteredEventFromLog(log);
                String id = hex(ev.componentId);
                if (registrazioni.putIfAbsent(id, new Registrazione(ev.purl, ev.license, ev.sbomRef)) == null) {
                    ordine.add(ev.purl);
                }
            }
            prossimoBlocco = ultimo.add(BigInteger.ONE);
        } catch (IOException e) {
            throw new RegistroNonRaggiungibileException(url, e);
        }
    }

    private Optional<Registrazione> registrazione(String idHex) {
        Registrazione r = registrazioni.get(idHex);
        if (r == null) {
            aggiornaRegistrazioni();
            r = registrazioni.get(idHex);
        }
        return Optional.ofNullable(r);
    }

    private String purlDaId(String idHex) {
        return registrazione(idHex).map(Registrazione::purl).orElseThrow(() -> new BeGrapeException(
                "Il registro contiene l'id " + idHex + " senza evento di registrazione",
                "verificare che i log del nodo non siano stati potati (usare un nodo con i log completi)"));
    }

    private String purlDaIdOppureId(String idHex) {
        try {
            return registrazione(idHex).map(Registrazione::purl).orElse(idHex);
        } catch (BeGrapeException e) {
            return idHex;
        }
    }

    // --- letture ---

    @Override
    public Optional<Componente> componente(String purl) {
        byte[] id = id(purl);
        if (!leggi(contratto.isRegistered(id))) {
            return Optional.empty();
        }
        var t = leggi(contratto.getComponent(id));
        Registrazione r = registrazione(hex(id)).orElse(new Registrazione(purl, "", ""));
        Optional<String> hash = Arrays32.zero(t.component3()) ? Optional.empty()
                : Optional.of(Numeric.toHexStringNoPrefix(t.component3()));
        return Optional.of(new Componente(purl, r.licenza(), t.component1(),
                Instant.ofEpochSecond(t.component2().longValue()), hash,
                r.riferimento().isEmpty() ? Optional.empty() : Optional.of(r.riferimento()), dipendenzeDirette(purl)));
    }

    @Override
    @SuppressWarnings("unchecked")
    public List<String> dipendenzeDirette(String purl) {
        List<String> nota = dipendenze.get(purl);
        if (nota != null) {
            return nota;
        }
        List<byte[]> ids = leggi(contratto.getDependencies(id(purl)));
        List<String> purls = ids.stream().map(b -> purlDaId(hex(b))).toList();
        if (!purls.isEmpty() || leggi(contratto.isRegistered(id(purl)))) {
            dipendenze.put(purl, purls); // archi immutabili: si possono tenere in cache
        }
        return purls;
    }

    @Override
    @SuppressWarnings("unchecked")
    public List<String> dipendentiDiretti(String purl) {
        byte[] id = id(purl);
        long n = leggi(contratto.getDependentsCount(id)).longValue();
        List<String> risultato = new ArrayList<>();
        for (long da = 0; da < n; da += 500) {
            List<byte[]> pagina = leggi(contratto.getDependents(id, BigInteger.valueOf(da), BigInteger.valueOf(500)));
            pagina.forEach(b -> risultato.add(purlDaId(hex(b))));
        }
        return risultato;
    }

    @Override
    @SuppressWarnings("unchecked")
    public List<Segnalazione> segnalazioni(String purl) {
        List<BeGrapeLedger.Vulnerability> voci = leggi(contratto.getVulnerabilities(id(purl)));
        return voci.stream().map(v -> new Segnalazione(CodificaId.decodifica(v.id),
                Gravita.values()[v.severity.intValueExact()], v.reporter, Instant.ofEpochSecond(v.reportedAt.longValue()),
                v.withdrawn, v.withdrawn ? Optional.of(Instant.ofEpochSecond(v.withdrawnAt.longValue())) : Optional.empty()))
                .toList();
    }

    @Override
    public boolean segnalataAttiva(String purl, String idVulnerabilita) {
        return leggi(contratto.isReported(id(purl), CodificaId.codifica(idVulnerabilita)));
    }

    @Override
    public synchronized long numeroComponenti() {
        aggiornaRegistrazioni();
        return ordine.size();
    }

    @Override
    public synchronized String purlAllIndice(long i) {
        if (i >= ordine.size()) {
            aggiornaRegistrazioni();
        }
        return ordine.get((int) i);
    }

    // --- scritture ---

    private Credentials credenziali(String operazione) {
        return credenziali.orElseThrow(() -> new CredenzialiMancantiException(operazione));
    }

    /** Una sola eth_estimateGas; un revert si decodifica qui, prima di spendere gas (§6.5). */
    private BigInteger stima(Transaction tx) {
        try {
            EthEstimateGas r = web3j.ethEstimateGas(tx).send();
            if (r.hasError()) {
                throw decodificatore.decodifica(datiRevert(r.getError()), tx.getFrom());
            }
            return r.getAmountUsed();
        } catch (IOException e) {
            throw new RegistroNonRaggiungibileException(url, e);
        }
    }

    private static String datiRevert(Response.Error errore) {
        Object dati = errore.getData();
        if (dati instanceof String s && s.startsWith("0x")) {
            return s;
        }
        String testo = String.valueOf(dati);
        int i = testo.indexOf("0x");
        return i >= 0 ? testo.substring(i).replaceAll("[^0-9a-fA-Fx].*", "") : errore.getMessage();
    }

    /** Stima, imposta il limite a stima × 1,2 e invia attendendo la ricevuta. */
    private synchronized TransactionReceipt invia(String operazione, RemoteFunctionCall<TransactionReceipt> chiamata) {
        Credentials c = credenziali(operazione);
        verificaRete();
        BigInteger stima = stima(Transaction.createEthCallTransaction(c.getAddress(), indirizzo, chiamata.encodeFunctionCall()));
        return inviaConStima(operazione, chiamata, stima);
    }

    private TransactionReceipt inviaConStima(String operazione, RemoteFunctionCall<TransactionReceipt> chiamata, BigInteger stima) {
        gas.imposta(stima);
        try {
            return chiamata.send();
        } catch (IOException e) {
            throw new RegistroNonRaggiungibileException(url, e);
        } catch (TransactionException e) {
            throw new BeGrapeException("La transazione " + operazione + " è fallita: " + e.getMessage(),
                    "ripetere l'operazione; se persiste controllare lo stato del registro con le funzioni di lettura", e);
        } catch (Exception e) {
            throw new BeGrapeException("Invio della transazione " + operazione + " non riuscito: " + e.getMessage(),
                    "controllare il nodo e le credenziali", e);
        }
    }

    @Override
    public String registra(RichiestaRegistrazione r) {
        invia("registra", contratto.register(r.purl(), r.licenza(), hash(r), r.riferimentoSbom().orElse(""),
                r.dipendenze().stream().map(ClientRegistroWeb3j::id).toList()));
        return hex(id(r.purl()));
    }

    private static byte[] hash(RichiestaRegistrazione r) {
        return r.hashSbom().map(Numeric::hexStringToByteArray).orElse(new byte[32]);
    }

    @Override
    public synchronized int registraBatch(List<RichiestaRegistrazione> lotto) {
        if (lotto.isEmpty()) {
            return 0;
        }
        Credentials c = credenziali("registraBatch");
        verificaRete();
        Map<String, String> nomi = new HashMap<>();
        List<BeGrapeLedger.ComponentRegistration> voci = new ArrayList<>();
        for (RichiestaRegistrazione r : lotto) {
            nomi.put(hex(id(r.purl())), r.purl());
            r.dipendenze().forEach(d -> nomi.put(hex(id(d)), d));
            voci.add(new BeGrapeLedger.ComponentRegistration(r.purl(), r.licenza(), hash(r),
                    r.riferimentoSbom().orElse(""), r.dipendenze().stream().map(ClientRegistroWeb3j::id).toList()));
        }
        var chiamata = contratto.registerBatch(voci);
        BigInteger stima;
        try {
            stima = stima(Transaction.createEthCallTransaction(c.getAddress(), indirizzo, chiamata.encodeFunctionCall()));
        } catch (BeGrapeException e) {
            // ri-decodifica con i purl del lotto, che possono non essere ancora nei log
            throw rinomina(e, nomi);
        }
        if (stima.longValue() > GAS_MASSIMO_LOTTO && lotto.size() > 1) {
            int meta = lotto.size() / 2;
            return registraBatch(lotto.subList(0, meta)) + registraBatch(lotto.subList(meta, lotto.size()));
        }
        TransactionReceipt ricevuta = inviaConStima("registraBatch", chiamata, stima);
        return (int) ricevuta.getLogs().stream()
                .filter(l -> !l.getTopics().isEmpty() && l.getTopics().get(0).equals(FIRMA_REGISTRAZIONE)).count();
    }

    private static BeGrapeException rinomina(BeGrapeException e, Map<String, String> nomi) {
        if (e instanceof it.poliba.begrape.errori.DipendenzaNonRegistrataException) {
            for (var voce : nomi.entrySet()) {
                if (e.getMessage().contains(voce.getKey())) {
                    return new it.poliba.begrape.errori.DipendenzaNonRegistrataException(voce.getValue());
                }
            }
        }
        return e;
    }

    @Override
    public void segnala(String purl, String idVulnerabilita, Gravita gravita) {
        invia("segnala", contratto.report(purl, CodificaId.codifica(idVulnerabilita), BigInteger.valueOf(gravita.ordinal())));
    }

    @Override
    public void ritira(String purl, String idVulnerabilita) {
        invia("ritira", contratto.withdraw(purl, CodificaId.codifica(idVulnerabilita)));
    }

    @Override
    public void concediRuolo(Ruolo ruolo, String indirizzoAccount) {
        invia("concediRuolo", contratto.grantRole(Hash.sha3(ruolo.nomeNelContratto().getBytes()), indirizzoAccount));
    }

    @Override
    public void revocaRuolo(Ruolo ruolo, String indirizzoAccount) {
        invia("revocaRuolo", contratto.revokeRole(Hash.sha3(ruolo.nomeNelContratto().getBytes()), indirizzoAccount));
    }

    // --- sottoscrizione (rf-09_01) ---

    @Override
    public Sottoscrizione sottoscrivi(Set<String> purl, AscoltatoreAlert ascoltatore) {
        verificaRete();
        String[] ids = purl.stream().map(p -> hex(id(p))).toArray(String[]::new);
        var filtro = new EthFilter(DefaultBlockParameterName.LATEST, DefaultBlockParameterName.LATEST, indirizzo)
                .addSingleTopic(FIRMA_ALERT).addOptionalTopics(ids);
        Map<String, TransactionReceipt> ricevute = new ConcurrentHashMap<>();
        Disposable d = web3j.ethLogFlowable(filtro).subscribe(
                log -> ascoltatore.suAlert(alert(log, ricevute)),
                errore -> { /* il polling si interrompe: l'errore resta nel log di web3j */ });
        return d::dispose;
    }

    /** Ricava origine e gravità dalla segnalazione nella stessa transazione (scelta del gruppo, C5). */
    private Alert alert(Log log, Map<String, TransactionReceipt> ricevute) throws IOException {
        String colpito = purlDaId(log.getTopics().get(1));
        String id = CodificaId.decodifica(log.getTopics().get(2));
        String tx = log.getTransactionHash();
        TransactionReceipt ricevuta = ricevute.get(tx);
        if (ricevuta == null) {
            ricevuta = web3j.ethGetTransactionReceipt(tx).send().getTransactionReceipt().orElseThrow();
            ricevute.put(tx, ricevuta);
        }
        String origine = colpito;
        Gravita gravita = Gravita.UNKNOWN;
        for (Log l : ricevuta.getLogs()) {
            if (l.getTopics().size() == 4 && l.getTopics().get(0).equals(FIRMA_SEGNALAZIONE)
                    && l.getTopics().get(2).equals(log.getTopics().get(2))) {
                origine = purlDaId(l.getTopics().get(1));
                @SuppressWarnings("rawtypes")
                List<Type> dati = FunctionReturnDecoder.decode(l.getData(),
                        List.of((TypeReference) new TypeReference<Uint8>() { }, (TypeReference) new TypeReference<Utf8String>() { }));
                gravita = Gravita.values()[((Uint8) dati.get(0)).getValue().intValue()];
            }
        }
        return new Alert(colpito, origine, id, gravita, log.getBlockNumber().longValue(), tx);
    }

    @Override
    public void close() {
        web3j.shutdown();
        esecutore.shutdownNow();
    }

    /** Fornisce al wrapper il limite di gas stimato per la prossima transazione: mai un valore fisso (§6.5). */
    static final class GasStimato implements ContractGasProvider {
        private BigInteger limite = BigInteger.ZERO;

        void imposta(BigInteger stima) {
            limite = stima.multiply(BigInteger.valueOf(12)).divide(BigInteger.TEN);
        }

        @Override
        public BigInteger getGasPrice() {
            return BigInteger.valueOf(2_000_000_000L);
        }

        @Override
        public BigInteger getGasLimit(Transaction tx) {
            return limite;
        }

        @Override
        public BigInteger getGasLimit() {
            return limite;
        }
    }

    /** Piccolo aiuto per bytes32 nulli. */
    private static final class Arrays32 {
        static boolean zero(byte[] b) {
            for (byte x : b) {
                if (x != 0) {
                    return false;
                }
            }
            return true;
        }
    }
}
