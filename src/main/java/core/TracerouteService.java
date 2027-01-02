package core;

import model.HopResult;
import org.pcap4j.core.BpfProgram.BpfCompileMode;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.IcmpV4CommonPacket;
import org.pcap4j.packet.IcmpV4EchoReplyPacket;
import org.pcap4j.packet.IcmpV4TimeExceededPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.namednumber.IcmpV4Type;
import org.pcap4j.util.LinkLayerAddress;
import org.pcap4j.util.MacAddress;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Consumer;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Traceroute service with Pcap4J raw-socket fast-path (TTL 1..maxHops)
 * and automatic OS CLI (traceroute/tracert/ping -t) + UDP fallback.
 *
 * @author phat
 */
public class TracerouteService {

    public static final int DEFAULT_MAX_HOPS = 30;
    public static final int DEFAULT_TIMEOUT_MS = 1500;

    private static final Pattern HOP_LINE_PATTERN =
            Pattern.compile("^\\s*(\\d+)\\s+(.+)$");
    private static final Pattern IPV4_PATTERN =
            Pattern.compile("\\b((?:\\d{1,3}\\.){3}\\d{1,3})\\b");
    private static final Pattern RTT_MS_PATTERN =
            Pattern.compile("([0-9]+(?:\\.[0-9]+)?)\\s*ms", Pattern.CASE_INSENSITIVE);
    private static final Pattern PING_FROM_PATTERN =
            Pattern.compile("From\\s+(?:[^\\s(]+\\s+\\()?((?:\\d{1,3}\\.){3}\\d{1,3})\\)?", Pattern.CASE_INSENSITIVE);
    private static final Pattern PING_TIME_PATTERN =
            Pattern.compile("time[=<]\\s*([0-9]+(?:\\.[0-9]+)?)\\s*ms", Pattern.CASE_INSENSITIVE);

    private final NetworkInfoService networkInfoService = new NetworkInfoService();
    private final ExecutorService executor = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "traceroute-worker");
        t.setDaemon(true);
        return t;
    });

    public Future<?> trace(String host, Consumer<HopResult> onHop, Runnable onDone) {
        return trace(host, DEFAULT_MAX_HOPS, DEFAULT_TIMEOUT_MS, onHop, onDone);
    }

    public Future<?> trace(
            String host,
            int maxHops,
            int timeoutMs,
            Consumer<HopResult> onHop,
            Runnable onDone) {

        int effectiveMaxHops = maxHops > 0 ? maxHops : DEFAULT_MAX_HOPS;
        int effectiveTimeout = timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;

        return executor.submit(() -> {
            try {
                String targetIp = networkInfoService.resolveToIpv4(host);
                boolean usedPcap = tryPcapTraceroute(targetIp, effectiveMaxHops, effectiveTimeout, onHop);
                if (!usedPcap && !Thread.currentThread().isInterrupted()) {
                    runFallbackTraceroute(targetIp, effectiveMaxHops, effectiveTimeout, onHop);
                }
            } catch (IOException e) {
                if (onHop != null && !Thread.currentThread().isInterrupted()) {
                    onHop.accept(HopResult.timeout(1));
                }
            } finally {
                if (onDone != null) {
                    onDone.run();
                }
            }
        });
    }

    private boolean tryPcapTraceroute(
            String targetIp,
            int maxHops,
            int timeoutMs,
            Consumer<HopResult> onHop) {
        try {
            InetAddress targetAddr = InetAddress.getByName(targetIp);
            if (targetAddr.isLoopbackAddress() || !(targetAddr instanceof Inet4Address targetIpv4)) {
                return false;
            }

            List<PcapNetworkInterface> devs = Pcaps.findAllDevs();
            Optional<NetworkInfoService.GatewayInfo> gwOpt = networkInfoService.getDefaultGateway();
            String gwMacStr = gwOpt.map(NetworkInfoService.GatewayInfo::mac).orElse("");
            if (devs == null || devs.isEmpty() || gwMacStr.isBlank()) {
                return false;
            }

            PcapNetworkInterface chosenNif = null;
            Inet4Address srcIp = null;
            MacAddress srcMac = null;
            for (PcapNetworkInterface nif : devs) {
                if (nif.isLoopBack() || nif.getLinkLayerAddresses().isEmpty()) {
                    continue;
                }
                Optional<Inet4Address> ipv4 = nif.getAddresses().stream()
                        .map(a -> a.getAddress())
                        .filter(Inet4Address.class::isInstance)
                        .map(Inet4Address.class::cast)
                        .findFirst();
                if (ipv4.isPresent()) {
                    chosenNif = nif;
                    srcIp = ipv4.get();
                    LinkLayerAddress lla = nif.getLinkLayerAddresses().get(0);
                    srcMac = MacAddress.getByAddress(lla.getAddress());
                    if (gwOpt.isPresent() && nif.getName().equals(gwOpt.get().interfaceName())) {
                        break;
                    }
                }
            }

            if (chosenNif == null || srcIp == null || srcMac == null) {
                return false;
            }

            MacAddress dstMac = MacAddress.getByName(gwMacStr);
            short identifier = (short) (System.nanoTime() & 0xFFFF);
            byte[] payload = "NetDiagToolTrace".getBytes(StandardCharsets.US_ASCII);

            try (PcapHandle handle = chosenNif.openLive(65536, PromiscuousMode.NONPROMISCUOUS, 50)) {
                handle.setFilter("icmp", BpfCompileMode.OPTIMIZE);

                for (int ttl = 1; ttl <= maxHops; ttl++) {
                    if (Thread.currentThread().isInterrupted()) {
                        break;
                    }

                    Packet probe = PingService.buildIcmpEchoPacket(
                            srcMac, dstMac, srcIp, targetIpv4,
                            identifier, (short) ttl, (byte) ttl, payload
                    );

                    long startNs = System.nanoTime();
                    handle.sendPacket(probe);

                    HopOutcome outcome = waitForHopPacket(handle, targetIp, identifier, ttl, startNs, timeoutMs);
                    if (onHop != null) {
                        onHop.accept(outcome.hop());
                    }
                    if (outcome.reachedDestination()) {
                        break;
                    }
                }
                return true;
            }
        } catch (Throwable t) {
            return false;
        }
    }

    private HopOutcome waitForHopPacket(
            PcapHandle handle,
            String targetIp,
            short expectedId,
            int ttl,
            long startNs,
            int timeoutMs) throws Exception {

        long deadlineNs = startNs + timeoutMs * 1_000_000L;
        while (System.nanoTime() < deadlineNs && !Thread.currentThread().isInterrupted()) {
            Packet packet = handle.getNextPacket();
            if (packet == null) {
                continue;
            }
            IpV4Packet ipPacket = packet.get(IpV4Packet.class);
            IcmpV4CommonPacket icmpCommon = packet.get(IcmpV4CommonPacket.class);
            if (ipPacket == null || icmpCommon == null) {
                continue;
            }

            IcmpV4Type type = icmpCommon.getHeader().getType();
            String responderIp = ipPacket.getHeader().getSrcAddr().getHostAddress();
            double rttMs = round2((System.nanoTime() - startNs) / 1_000_000.0);

            if (IcmpV4Type.ECHO_REPLY.equals(type)) {
                IcmpV4EchoReplyPacket reply = packet.get(IcmpV4EchoReplyPacket.class);
                if (reply != null
                        && (reply.getHeader().getIdentifier() & 0xFFFF) == (expectedId & 0xFFFF)
                        && responderIp.equals(targetIp)) {
                    String ptr = networkInfoService.reverseDns(responderIp);
                    return new HopOutcome(HopResult.ok(ttl, responderIp, ptr, rttMs), true);
                }
            } else if (IcmpV4Type.TIME_EXCEEDED.equals(type)) {
                IcmpV4TimeExceededPacket timeExceeded = packet.get(IcmpV4TimeExceededPacket.class);
                if (timeExceeded != null) {
                    String ptr = networkInfoService.reverseDns(responderIp);
                    return new HopOutcome(HopResult.ok(ttl, responderIp, ptr, rttMs), false);
                }
            }
        }
        return new HopOutcome(HopResult.timeout(ttl), false);
    }

    private void runFallbackTraceroute(
            String targetIp,
            int maxHops,
            int timeoutMs,
            Consumer<HopResult> onHop) {

        boolean cliAvailable = tryCliTraceroute(targetIp, maxHops, timeoutMs, onHop);
        if (!cliAvailable && !Thread.currentThread().isInterrupted()) {
            runPingTtlAndUdpFallback(targetIp, maxHops, timeoutMs, onHop);
        }
    }

    private boolean tryCliTraceroute(
            String targetIp,
            int maxHops,
            int timeoutMs,
            Consumer<HopResult> onHop) {

        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        List<String> cmd = new ArrayList<>();
        if (windows) {
            cmd.add("tracert");
            cmd.add("-d");
            cmd.add("-h");
            cmd.add(Integer.toString(maxHops));
            cmd.add("-w");
            cmd.add(Integer.toString(timeoutMs));
            cmd.add(targetIp);
        } else {
            int waitSec = Math.max(1, (int) Math.ceil(timeoutMs / 1000.0));
            cmd.add("traceroute");
            cmd.add("-n");
            cmd.add("-m");
            cmd.add(Integer.toString(maxHops));
            cmd.add("-w");
            cmd.add(Integer.toString(waitSec));
            cmd.add("-q");
            cmd.add("1");
            cmd.add(targetIp);
        }

        Process proc = null;
        try {
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            proc = pb.start();

            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (Thread.currentThread().isInterrupted()) {
                        proc.destroyForcibly();
                        return true;
                    }
                    HopResult parsed = parseTracerouteLine(line);
                    if (parsed != null && onHop != null) {
                        onHop.accept(parsed);
                    }
                }
            }
            proc.waitFor();
            return true;
        } catch (InterruptedException e) {
            if (proc != null) {
                proc.destroyForcibly();
            }
            Thread.currentThread().interrupt();
            return true;
        } catch (IOException e) {
            // traceroute/tracert binary not installed
            return false;
        }
    }

    private HopResult parseTracerouteLine(String line) {
        Matcher lineMatcher = HOP_LINE_PATTERN.matcher(line);
        if (!lineMatcher.find()) {
            return null;
        }
        int ttl;
        try {
            ttl = Integer.parseInt(lineMatcher.group(1));
        } catch (NumberFormatException e) {
            return null;
        }

        String rest = lineMatcher.group(2).trim();
        Matcher ipMatcher = IPV4_PATTERN.matcher(rest);
        if (!ipMatcher.find()) {
            if (rest.contains("*")) {
                return HopResult.timeout(ttl);
            }
            return null;
        }

        String hopIp = ipMatcher.group(1);
        double rttMs = 0.0;
        Matcher rttMatcher = RTT_MS_PATTERN.matcher(rest);
        if (rttMatcher.find()) {
            try {
                rttMs = Double.parseDouble(rttMatcher.group(1));
            } catch (NumberFormatException ignored) {
            }
        }
        String ptr = networkInfoService.reverseDns(hopIp);
        return HopResult.ok(ttl, hopIp, ptr, round2(rttMs));
    }

    private void runPingTtlAndUdpFallback(
            String targetIp,
            int maxHops,
            int timeoutMs,
            Consumer<HopResult> onHop) {

        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        int waitSec = Math.max(1, (int) Math.ceil(timeoutMs / 1000.0));

        for (int ttl = 1; ttl <= maxHops; ttl++) {
            if (Thread.currentThread().isInterrupted()) {
                break;
            }

            // Send lightweight UDP probe to trigger path discovery if needed
            sendUdpProbe(targetIp, 33434 + ttl, timeoutMs);

            List<String> cmd = new ArrayList<>();
            if (windows) {
                cmd.add("ping");
                cmd.add("-n");
                cmd.add("1");
                cmd.add("-i");
                cmd.add(Integer.toString(ttl));
                cmd.add("-w");
                cmd.add(Integer.toString(timeoutMs));
                cmd.add(targetIp);
            } else {
                cmd.add("ping");
                cmd.add("-c");
                cmd.add("1");
                cmd.add("-t");
                cmd.add(Integer.toString(ttl));
                cmd.add("-W");
                cmd.add(Integer.toString(waitSec));
                cmd.add(targetIp);
            }

            Process proc = null;
            try {
                long startNs = System.nanoTime();
                ProcessBuilder pb = new ProcessBuilder(cmd);
                pb.redirectErrorStream(true);
                proc = pb.start();

                StringBuilder output = new StringBuilder();
                try (BufferedReader reader = new BufferedReader(
                        new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = reader.readLine()) != null) {
                        if (Thread.currentThread().isInterrupted()) {
                            proc.destroyForcibly();
                            return;
                        }
                        output.append(line).append('\n');
                    }
                }
                int exitCode = proc.waitFor();
                double elapsedMs = (System.nanoTime() - startNs) / 1_000_000.0;
                String text = output.toString();

                if (exitCode == 0) {
                    Matcher timeMatcher = PING_TIME_PATTERN.matcher(text);
                    double rttMs = timeMatcher.find() ? Double.parseDouble(timeMatcher.group(1)) : elapsedMs;
                    String ptr = networkInfoService.reverseDns(targetIp);
                    if (onHop != null) {
                        onHop.accept(HopResult.ok(ttl, targetIp, ptr, round2(rttMs)));
                    }
                    break;
                }

                Matcher fromMatcher = PING_FROM_PATTERN.matcher(text);
                if (fromMatcher.find()) {
                    String hopIp = fromMatcher.group(1);
                    String ptr = networkInfoService.reverseDns(hopIp);
                    if (onHop != null) {
                        onHop.accept(HopResult.ok(ttl, hopIp, ptr, round2(elapsedMs)));
                    }
                } else if (onHop != null) {
                    onHop.accept(HopResult.timeout(ttl));
                }
            } catch (InterruptedException e) {
                if (proc != null) {
                    proc.destroyForcibly();
                }
                Thread.currentThread().interrupt();
                break;
            } catch (IOException e) {
                if (onHop != null) {
                    onHop.accept(HopResult.timeout(ttl));
                }
            }
        }
    }

    private void sendUdpProbe(String targetIp, int port, int timeoutMs) {
        try (DatagramSocket socket = new DatagramSocket()) {
            socket.setSoTimeout(Math.min(timeoutMs, 200));
            byte[] data = new byte[16];
            DatagramPacket packet = new DatagramPacket(
                    data, data.length, InetAddress.getByName(targetIp), port);
            socket.send(packet);
        } catch (IOException ignored) {
        }
    }

    private static double round2(double value) {
        return Math.round(value * 100.0) / 100.0;
    }

    private record HopOutcome(HopResult hop, boolean reachedDestination) {
    }

    public void shutdown() {
        executor.shutdownNow();
    }
}
