package it.poliba.begrape.testkit;

import it.poliba.begrape.dominio.Alert;
import it.poliba.begrape.dominio.Componente;
import it.poliba.begrape.dominio.Gravita;
import it.poliba.begrape.dominio.RichiestaRegistrazione;
import it.poliba.begrape.dominio.Ruolo;
import it.poliba.begrape.dominio.Segnalazione;
import it.poliba.begrape.errori.AccountNonAutorizzatoException;
import it.poliba.begrape.errori.ComponenteGiaRegistratoException;
import it.poliba.begrape.errori.ComponenteNonRegistratoException;
import it.poliba.begrape.errori.CredenzialiMancantiException;
import it.poliba.begrape.errori.DipendenzaNonRegistrataException;
import it.poliba.begrape.errori.RegistroNonRaggiungibileException;
import it.poliba.begrape.errori.SegnalazioneNonAttivaException;
import it.poliba.begrape.errori.VulnerabilitaGiaSegnalataException;
import it.poliba.begrape.porte.AscoltatoreAlert;
import it.poliba.begrape.porte.ClientRegistro;
import it.poliba.begrape.porte.Sottoscrizione;

import java.time.Instant;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Registro in memoria con la stessa semantica di BeGrapeLedger: errori, salti del batch, propagazione con un alert
 * per nodo. L'account corrente si sceglie con {@link #comeAccount(String)}; {@code null} = sola lettura.
 */
public class ClientRegistroInMemoria implements ClientRegistro {

    public static final String AMMINISTRATORE = "0xadmin";

    private final Map<String, Componente> componenti = new LinkedHashMap<>();
    private final Map<String, List<String>> dipendenti = new HashMap<>();
    private final Map<String, List<Segnalazione>> segnalazioni = new HashMap<>();
    private final Map<Ruolo, Set<String>> ruoli = new EnumMap<>(Ruolo.class);
    private final List<Map.Entry<Set<String>, AscoltatoreAlert>> sottoscrittori = new CopyOnWriteArrayList<>();
    private final List<Alert> alertEmessi = new ArrayList<>();
    private final List<List<RichiestaRegistrazione>> lottiRicevuti = new ArrayList<>();
    private String account = AMMINISTRATORE;
    private boolean disponibile = true;
    private long blocco = 1;
    private int transazioni;

    public ClientRegistroInMemoria() {
        for (Ruolo r : Ruolo.values()) {
            ruoli.put(r, new HashSet<>());
        }
    }

    // --- controllo del fake ---

    public ClientRegistroInMemoria comeAccount(String account) {
        this.account = account;
        return this;
    }

    /**
     * Vista dello stesso registro con un account fisso ({@code null} = sola lettura): ogni chiamata imposta
     * l'account prima di delegare. Serve a chi usa più client con credenziali diverse.
     */
    public ClientRegistro vista(String accountVista) {
        return (ClientRegistro) java.lang.reflect.Proxy.newProxyInstance(ClientRegistro.class.getClassLoader(),
                new Class<?>[]{ClientRegistro.class}, (proxy, metodo, argomenti) -> {
                    synchronized (this) {
                        String prima = account;
                        account = accountVista;
                        try {
                            return metodo.invoke(this, argomenti);
                        } catch (java.lang.reflect.InvocationTargetException e) {
                            throw e.getCause();
                        } finally {
                            account = prima;
                        }
                    }
                });
    }

    public ClientRegistroInMemoria conRuolo(Ruolo ruolo, String account) {
        ruoli.get(ruolo).add(account);
        return this;
    }

    public ClientRegistroInMemoria irraggiungibile() {
        this.disponibile = false;
        return this;
    }

    public List<Alert> alertEmessi() {
        return List.copyOf(alertEmessi);
    }

    public List<List<RichiestaRegistrazione>> lottiRicevuti() {
        return List.copyOf(lottiRicevuti);
    }

    /** Numero di transazioni andate a buon fine (rf-04_05: zero senza credenziali). */
    public int transazioni() {
        return transazioni;
    }

    public boolean haRuolo(Ruolo ruolo, String account) {
        return ruoli.get(ruolo).contains(account);
    }

    // --- letture ---

    private void raggiungibile() {
        if (!disponibile) {
            throw new RegistroNonRaggiungibileException("in-memoria");
        }
    }

    @Override
    public boolean disponibile() {
        return disponibile;
    }

    @Override
    public synchronized Optional<Componente> componente(String purl) {
        raggiungibile();
        return Optional.ofNullable(componenti.get(purl));
    }

    @Override
    public synchronized List<String> dipendenzeDirette(String purl) {
        raggiungibile();
        Componente c = componenti.get(purl);
        return c == null ? List.of() : c.dipendenze();
    }

    @Override
    public synchronized List<String> dipendentiDiretti(String purl) {
        raggiungibile();
        return List.copyOf(dipendenti.getOrDefault(purl, List.of()));
    }

    @Override
    public synchronized List<Segnalazione> segnalazioni(String purl) {
        raggiungibile();
        return List.copyOf(segnalazioni.getOrDefault(purl, List.of()));
    }

    @Override
    public synchronized boolean segnalataAttiva(String purl, String id) {
        raggiungibile();
        return trova(purl, id).filter(Segnalazione::attiva).isPresent();
    }

    @Override
    public synchronized long numeroComponenti() {
        raggiungibile();
        return componenti.size();
    }

    @Override
    public synchronized String purlAllIndice(long i) {
        return new ArrayList<>(componenti.keySet()).get((int) i);
    }

    // --- scritture ---

    private void richiedi(Ruolo ruolo, String operazione) {
        raggiungibile();
        if (account == null) {
            throw new CredenzialiMancantiException(operazione);
        }
        if (!ruoli.get(ruolo).contains(account)) {
            throw new AccountNonAutorizzatoException(account, "manca il ruolo " + ruolo.nomeNelContratto());
        }
    }

    @Override
    public synchronized String registra(RichiestaRegistrazione r) {
        richiedi(Ruolo.REGISTRANTE, "registra");
        if (componenti.containsKey(r.purl())) {
            throw new ComponenteGiaRegistratoException(r.purl());
        }
        controllaDipendenze(r, Set.of());
        scrivi(r);
        transazioni++;
        return r.purl();
    }

    @Override
    public synchronized int registraBatch(List<RichiestaRegistrazione> lotto) {
        richiedi(Ruolo.REGISTRANTE, "registraBatch");
        lottiRicevuti.add(List.copyOf(lotto));
        // controllo preventivo: una dipendenza mancante annulla tutto il lotto
        Set<String> nelLotto = new HashSet<>();
        for (RichiestaRegistrazione r : lotto) {
            if (!componenti.containsKey(r.purl())) {
                controllaDipendenze(r, nelLotto);
            }
            nelLotto.add(r.purl());
        }
        int nuovi = 0;
        for (RichiestaRegistrazione r : lotto) {
            if (!componenti.containsKey(r.purl())) {
                scrivi(r);
                nuovi++;
            }
        }
        transazioni++;
        return nuovi;
    }

    private void controllaDipendenze(RichiestaRegistrazione r, Set<String> registratePrima) {
        for (String d : r.dipendenze()) {
            if (!componenti.containsKey(d) && !registratePrima.contains(d)) {
                throw new DipendenzaNonRegistrataException(d);
            }
        }
    }

    private void scrivi(RichiestaRegistrazione r) {
        componenti.put(r.purl(), new Componente(r.purl(), r.licenza(), account, Instant.ofEpochSecond(blocco++),
                r.hashSbom(), r.riferimentoSbom(), r.dipendenze()));
        for (String d : r.dipendenze()) {
            dipendenti.computeIfAbsent(d, k -> new ArrayList<>()).add(r.purl());
        }
    }

    @Override
    public synchronized void segnala(String purl, String id, Gravita gravita) {
        richiedi(Ruolo.SEGNALATORE, "segnala");
        if (!componenti.containsKey(purl)) {
            throw new ComponenteNonRegistratoException(purl);
        }
        Optional<Segnalazione> esistente = trova(purl, id);
        if (esistente.filter(Segnalazione::attiva).isPresent()) {
            throw new VulnerabilitaGiaSegnalataException(purl, id);
        }
        List<Segnalazione> lista = segnalazioni.computeIfAbsent(purl, k -> new ArrayList<>());
        Segnalazione nuova = new Segnalazione(id, gravita, account, Instant.ofEpochSecond(blocco), false, Optional.empty());
        esistente.ifPresentOrElse(s -> lista.set(lista.indexOf(s), nuova), () -> lista.add(nuova));
        propaga(purl, id, gravita);
        transazioni++;
    }

    private void propaga(String origine, String id, Gravita gravita) {
        long b = blocco++;
        String tx = "0x" + Long.toHexString(b);
        Set<String> visti = new HashSet<>();
        var coda = new ArrayDeque<String>();
        visti.add(origine);
        coda.add(origine);
        while (!coda.isEmpty()) {
            String n = coda.poll();
            Alert a = new Alert(n, origine, id, gravita, b, tx);
            alertEmessi.add(a);
            for (var s : sottoscrittori) {
                if (s.getKey().contains(n)) {
                    s.getValue().suAlert(a);
                }
            }
            for (String m : dipendenti.getOrDefault(n, List.of())) {
                if (visti.add(m)) {
                    coda.add(m);
                }
            }
        }
    }

    @Override
    public synchronized void ritira(String purl, String id) {
        richiedi(Ruolo.SEGNALATORE, "ritira");
        Segnalazione s = trova(purl, id).filter(Segnalazione::attiva)
                .orElseThrow(() -> new SegnalazioneNonAttivaException(purl, id));
        if (!s.segnalatore().equals(account)) {
            throw new AccountNonAutorizzatoException(account, "non è il segnalatore originale di " + id);
        }
        List<Segnalazione> lista = segnalazioni.get(purl);
        lista.set(lista.indexOf(s), new Segnalazione(id, s.gravita(), s.segnalatore(), s.data(), true,
                Optional.of(Instant.ofEpochSecond(blocco++))));
        transazioni++;
    }

    private Optional<Segnalazione> trova(String purl, String id) {
        return segnalazioni.getOrDefault(purl, List.of()).stream().filter(s -> s.idVulnerabilita().equals(id)).findFirst();
    }

    @Override
    public synchronized void concediRuolo(Ruolo ruolo, String indirizzo) {
        amministratore();
        ruoli.get(ruolo).add(indirizzo);
        transazioni++;
    }

    @Override
    public synchronized void revocaRuolo(Ruolo ruolo, String indirizzo) {
        amministratore();
        ruoli.get(ruolo).remove(indirizzo);
        transazioni++;
    }

    private void amministratore() {
        raggiungibile();
        if (account == null) {
            throw new CredenzialiMancantiException("gestione ruoli");
        }
        if (!AMMINISTRATORE.equals(account)) {
            throw new AccountNonAutorizzatoException(account, "manca il ruolo DEFAULT_ADMIN_ROLE");
        }
    }

    @Override
    public Sottoscrizione sottoscrivi(Set<String> purl, AscoltatoreAlert ascoltatore) {
        var voce = Map.entry(Set.copyOf(purl), ascoltatore);
        sottoscrittori.add(voce);
        return () -> sottoscrittori.remove(voce);
    }
}
