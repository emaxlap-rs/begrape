package it.team34.begrape.testkit;

import org.junit.jupiter.api.Assumptions;
import org.web3j.crypto.Bip32ECKeyPair;
import org.web3j.crypto.Credentials;
import org.web3j.crypto.MnemonicUtils;

import java.io.IOException;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;

/**
 * Nodo Anvil per i test: usa {@code BEGRAPE_URL_NODO} se impostata (Docker), altrimenti avvia {@code anvil} come
 * processo su una porta libera; se nessuno dei due è disponibile il test viene saltato con un messaggio chiaro.
 * Le chiavi si derivano a runtime dal mnemonico pubblico e documentato di Anvil: nessuna chiave nel sorgente.
 */
public final class NodoAnvil implements AutoCloseable {

    /** Mnemonico predefinito di Anvil/Hardhat, pubblico: gli account valgono solo su reti locali. */
    private static final String MNEMONICO = "test test test test test test test test test test test junk";

    private final String url;
    private final Process processo;

    private NodoAnvil(String url, Process processo) {
        this.url = url;
        this.processo = processo;
    }

    public static NodoAnvil avvia() {
        String esterno = System.getenv("BEGRAPE_URL_NODO");
        if (esterno != null && !esterno.isBlank()) {
            return new NodoAnvil(esterno, null);
        }
        try {
            int porta;
            try (ServerSocket s = new ServerSocket(0)) {
                porta = s.getLocalPort();
            }
            Process p = new ProcessBuilder("anvil", "--port", String.valueOf(porta), "--silent", "--chain-id", "31337")
                    .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
            long limite = System.nanoTime() + Duration.ofSeconds(15).toNanos();
            while (System.nanoTime() < limite) {
                try (Socket ignored = new Socket("127.0.0.1", porta)) {
                    return new NodoAnvil("http://127.0.0.1:" + porta, p);
                } catch (IOException attesa) {
                    Thread.sleep(50);
                }
            }
            p.destroyForcibly();
            Assumptions.abort("anvil non si è avviato entro 15 s");
        } catch (IOException e) {
            Assumptions.abort("Né BEGRAPE_URL_NODO né il comando anvil sono disponibili: test con blockchain saltato");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        throw new IllegalStateException("non raggiungibile");
    }

    public String url() {
        return url;
    }

    /** Account {@code i} del mnemonico di Anvil (0 = amministratore). */
    public static Credentials account(int i) {
        int h = Bip32ECKeyPair.HARDENED_BIT;
        var radice = Bip32ECKeyPair.generateKeyPair(MnemonicUtils.generateSeed(MNEMONICO, ""));
        return Credentials.create(Bip32ECKeyPair.deriveKeyPair(radice, new int[]{44 | h, 60 | h, h, 0, i}));
    }

    @Override
    public void close() {
        if (processo != null) {
            processo.destroy();
        }
    }
}
