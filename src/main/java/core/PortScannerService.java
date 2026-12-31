/*
 * Click nbfs://nbhost/SystemFileSystem/Templates/Licenses/license-default.txt to change this license
 * Click nbfs://nbhost/SystemFileSystem/Templates/Classes/Class.java to edit this template
 */
package core;
import model.PortResult;
import java.io.InputStream;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.*;
import java.util.function.Consumer;
/**
 *
 * @author phat
 */
public class PortScannerService {
    private final ExecutorService pool = Executors.newFixedThreadPool(100);

    public Future<?> scanRange(String host, int startPort, int endPort, int timeoutMs,
                               Consumer<List<PortResult>> onBatch, Runnable onDone) {
        return pool.submit(() -> {
            List<PortResult> buffer = new CopyOnWriteArrayList<>();
            long lastFlush = System.currentTimeMillis();

            for (int port = startPort; port <= endPort && !Thread.currentThread().isInterrupted(); port++) {
                buffer.add(scanSingle(host, port, timeoutMs));
                if (buffer.size() >= 25 || System.currentTimeMillis() - lastFlush >= 100) {
                    onBatch.accept(List.copyOf(buffer));
                    buffer.clear();
                    lastFlush = System.currentTimeMillis();
                }
            }
            if (!buffer.isEmpty()) onBatch.accept(List.copyOf(buffer));
            onDone.run();
        });
    }

    private PortResult scanSingle(String host, int port, int timeoutMs) {
        try (Socket socket = new Socket()) {
            socket.connect(new InetSocketAddress(host, port), timeoutMs);
            socket.setSoTimeout(300);
            String banner = readBanner(socket);
            return new PortResult(port, "OPEN", banner);
        } catch (ConnectException e) {
            return new PortResult(port, "CLOSED", "");
        } catch (SocketTimeoutException e) {
            return new PortResult(port, "FILTERED", "");
        } catch (Exception e) {
            return new PortResult(port, "CLOSED", "");
        }
    }

    private String readBanner(Socket socket) {
        try {
            InputStream in = socket.getInputStream();
            byte[] buf = new byte[512];
            int len = in.read(buf);
            return len > 0 ? new String(buf, 0, len, StandardCharsets.UTF_8).trim() : "";
        } catch (Exception e) {
            return "";
        }
    }

    public void shutdown() {
        pool.shutdownNow();
    }
}
