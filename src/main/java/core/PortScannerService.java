package core;

import model.PortResult;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ConnectException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.SocketTimeoutException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.BiConsumer;
import java.util.function.Consumer;

/**
 * Multi-threaded TCP Connect port scanner with batching, progress tracking,
 * immediate cancellation, and HTTP/SSH/FTP banner grabbing.
 *
 * @author phat
 */
public class PortScannerService {

    private static final int THREAD_POOL_SIZE = 100;
    private static final int BATCH_SIZE = 25;
    private static final long BATCH_INTERVAL_MS = 100L;
    private static final int BANNER_TIMEOUT_MS = 300;
    private static final int MAX_BANNER_BYTES = 512;

    private final ExecutorService workerPool = Executors.newFixedThreadPool(THREAD_POOL_SIZE);
    private final ExecutorService coordinatorPool = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "port-scan-coordinator");
        t.setDaemon(true);
        return t;
    });

    public Future<?> scanRange(
            String host,
            int startPort,
            int endPort,
            int timeoutMs,
            Consumer<List<PortResult>> onBatch,
            BiConsumer<Integer, Integer> onProgress,
            Consumer<Boolean> onDone) {

        return coordinatorPool.submit(() -> {
            int total = endPort - startPort + 1;
            CompletionService<PortResult> ecs = new ExecutorCompletionService<>(workerPool);
            List<Future<PortResult>> submittedTasks = new ArrayList<>(total);
            Set<Socket> activeSockets = ConcurrentHashMap.newKeySet();
            boolean cancelled = false;

            try {
                for (int port = startPort; port <= endPort; port++) {
                    if (Thread.currentThread().isInterrupted()) {
                        cancelled = true;
                        break;
                    }
                    final int targetPort = port;
                    submittedTasks.add(ecs.submit(() -> scanSingle(host, targetPort, timeoutMs, activeSockets)));
                }

                List<PortResult> buffer = new ArrayList<>(BATCH_SIZE);
                int completed = 0;
                long lastFlush = System.currentTimeMillis();

                while (!cancelled && completed < total) {
                    if (Thread.currentThread().isInterrupted()) {
                        cancelled = true;
                        break;
                    }

                    Future<PortResult> doneFuture = ecs.poll(BATCH_INTERVAL_MS, TimeUnit.MILLISECONDS);
                    if (doneFuture != null) {
                        try {
                            buffer.add(doneFuture.get());
                        } catch (ExecutionException ignored) {
                            // scanSingle handles expected network exceptions
                        }
                        completed++;
                    }

                    long now = System.currentTimeMillis();
                    if (!buffer.isEmpty() && (buffer.size() >= BATCH_SIZE || now - lastFlush >= BATCH_INTERVAL_MS)) {
                        onBatch.accept(List.copyOf(buffer));
                        onProgress.accept(completed, total);
                        buffer.clear();
                        lastFlush = now;
                    }
                }

                if (!cancelled && !buffer.isEmpty()) {
                    onBatch.accept(List.copyOf(buffer));
                    onProgress.accept(completed, total);
                }
            } catch (InterruptedException e) {
                cancelled = true;
                Thread.currentThread().interrupt();
            } finally {
                if (cancelled) {
                    for (Future<PortResult> task : submittedTasks) {
                        task.cancel(true);
                    }
                    for (Socket socket : activeSockets) {
                        closeQuietly(socket);
                    }
                }
                onDone.accept(cancelled);
            }
        });
    }

    private PortResult scanSingle(String host, int port, int timeoutMs, Set<Socket> activeSockets) {
        if (Thread.currentThread().isInterrupted()) {
            return new PortResult(port, "CLOSED", "");
        }
        Socket socket = new Socket();
        activeSockets.add(socket);
        try (socket) {
            socket.connect(new InetSocketAddress(host, port), timeoutMs);
            socket.setSoTimeout(BANNER_TIMEOUT_MS);
            String banner = readBanner(socket);
            return new PortResult(port, "OPEN", banner);
        } catch (ConnectException e) {
            return new PortResult(port, "CLOSED", "");
        } catch (SocketTimeoutException e) {
            return new PortResult(port, "FILTERED", "");
        } catch (IOException e) {
            return new PortResult(port, "CLOSED", "");
        } finally {
            activeSockets.remove(socket);
        }
    }

    private String readBanner(Socket socket) {
        try {
            InputStream in = socket.getInputStream();
            byte[] buf = new byte[MAX_BANNER_BYTES];
            int len = tryRead(in, buf);

            if (len <= 0) {
                OutputStream out = socket.getOutputStream();
                out.write("HEAD / HTTP/1.0\r\n\r\n".getBytes(StandardCharsets.US_ASCII));
                out.flush();
                len = tryRead(in, buf);
            }

            if (len <= 0) {
                return "";
            }
            return sanitizeBanner(new String(buf, 0, len, StandardCharsets.UTF_8));
        } catch (IOException e) {
            return "";
        }
    }

    private int tryRead(InputStream in, byte[] buf) throws IOException {
        try {
            return in.read(buf);
        } catch (SocketTimeoutException e) {
            return -1;
        }
    }

    private String sanitizeBanner(String raw) {
        StringBuilder sb = new StringBuilder(raw.length());
        boolean lastWasSpace = false;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c == '\r' || c == '\n' || c == '\t') {
                if (!lastWasSpace && sb.length() > 0) {
                    sb.append(' ');
                    lastWasSpace = true;
                }
            } else if (c >= 0x20 && c != 0x7F && !Character.isISOControl(c)) {
                sb.append(c);
                lastWasSpace = (c == ' ');
            }
        }
        return sb.toString().trim();
    }

    private void closeQuietly(Socket socket) {
        try {
            socket.close();
        } catch (IOException ignored) {
        }
    }

    public void shutdown() {
        workerPool.shutdownNow();
        coordinatorPool.shutdownNow();
    }
}
