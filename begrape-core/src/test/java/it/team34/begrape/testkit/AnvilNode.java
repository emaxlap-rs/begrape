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
 * Anvil node for tests: uses {@code BEGRAPE_NODE_URL} when set (Docker), otherwise starts
 * {@code anvil} on a free port; if neither is available the test is skipped with a clear message.
 * Keys are derived at runtime from Anvil's public, documented mnemonic: no keys in source code.
 */
public final class AnvilNode implements AutoCloseable {

    /** Default Anvil/Hardhat mnemonic (public): accounts are only valid on local networks. */
    private static final String MNEMONIC = "test test test test test test test test test test test junk";

    private final String url;
    private final Process process;

    private AnvilNode(String url, Process process) {
        this.url = url;
        this.process = process;
    }

    public static AnvilNode start() {
        String external = System.getenv("BEGRAPE_NODE_URL");
        if (external != null && !external.isBlank()) {
            return new AnvilNode(external, null);
        }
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
            Assumptions.abort("anvil did not start within 15 s");
        } catch (IOException e) {
            Assumptions.abort("Neither BEGRAPE_NODE_URL nor anvil is available: blockchain test skipped");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        throw new IllegalStateException("unreachable");
    }

    public String url() {
        return url;
    }

    /** Account {@code i} from the Anvil mnemonic (0 = administrator). */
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
