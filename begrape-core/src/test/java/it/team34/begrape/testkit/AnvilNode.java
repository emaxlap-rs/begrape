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
 * Nodo Anvil per i test: usa {@code BEGRAPE_NODE_URL} se impostata (Docker), altrimenti avvia
 * {@code anvil} su una porta libera; se nessuno dei due è disponibile il test viene saltato,
 * oppure fallisce se {@code BEGRAPE_REQUIRE_ANVIL=true} (CI).
 * Le chiavi sono derivate a runtime dal mnemonico pubblico di Anvil: nessuna chiave nel sorgente.
 */
public final class AnvilNode implements AutoCloseable {

    /** Mnemonico predefinito di Anvil/Hardhat (pubblico): account validi solo su reti locali. */
    private static final String MNEMONIC = "test test test test test test test test test test test junk";

    private final String url;
    private final Process process;

    private AnvilNode(String url, Process process) {
        this.url = url;
        this.process = process;
    }

    /** Usa il nodo esterno oppure avvia un processo Anvil locale con chainId 31337. */
    public static AnvilNode start() {
        String external = System.getenv("BEGRAPE_NODE_URL");
        if (external != null && !external.isBlank()) {
            return new AnvilNode(external, null);
        }
        return startLocal();
    }

    /** Avvia sempre un nuovo processo, anche con BEGRAPE_NODE_URL: serve ai test che fermano o sostituiscono il nodo. */
    public static AnvilNode startLocal() {
        try {
            int port;
            try (ServerSocket s = new ServerSocket(0)) {
                port = s.getLocalPort();
            }
            Process p = new ProcessBuilder("anvil", "--port", String.valueOf(port), "--silent", "--chain-id", "31337")
                    .redirectErrorStream(true)
                    .redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .start();
            long deadline = System.nanoTime() + Duration.ofSeconds(15).toNanos();
            while (System.nanoTime() < deadline) {
                try (Socket ignored = new Socket("127.0.0.1", port)) {
                    return new AnvilNode("http://127.0.0.1:" + port, p);
                } catch (IOException waiting) {
                    Thread.sleep(50);
                }
            }
            p.destroyForcibly();
            unavailable("anvil non si è avviato entro 15 s");
        } catch (IOException e) {
            unavailable("Né BEGRAPE_NODE_URL né il comando anvil sono disponibili");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        throw new IllegalStateException("non raggiungibile");
    }

    /** Salta il test in corso, oppure lo fa fallire se {@code BEGRAPE_REQUIRE_ANVIL=true}. */
    public static void unavailable(String cause) {
        if (Boolean.parseBoolean(System.getenv("BEGRAPE_REQUIRE_ANVIL"))) {
            throw new IllegalStateException(cause + ", ma BEGRAPE_REQUIRE_ANVIL=true vieta di saltare il test. "
                    + "Azione: installare Foundry, che contiene anvil, oppure togliere la variabile");
        }
        Assumptions.abort(cause + ": test con blockchain saltato");
    }

    public String url() {
        return url;
    }

    /** Account {@code i} del mnemonico di Anvil (0 = amministratore). */
    public static Credentials account(int i) {
        int h = Bip32ECKeyPair.HARDENED_BIT;
        var root = Bip32ECKeyPair.generateKeyPair(MnemonicUtils.generateSeed(MNEMONIC, ""));
        return Credentials.create(Bip32ECKeyPair.deriveKeyPair(root, new int[]{44 | h, 60 | h, h, 0, i}));
    }

    @Override
    public void close() {
        if (process != null) {
            process.destroy();
        }
    }
}
