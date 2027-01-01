package core;

import model.PingResult;
import org.pcap4j.core.BpfProgram.BpfCompileMode;
import org.pcap4j.core.PcapHandle;
import org.pcap4j.core.PcapNetworkInterface;
import org.pcap4j.core.PcapNetworkInterface.PromiscuousMode;
import org.pcap4j.core.Pcaps;
import org.pcap4j.packet.EthernetPacket;
import org.pcap4j.packet.IcmpV4CommonPacket;
import org.pcap4j.packet.IcmpV4EchoPacket;
import org.pcap4j.packet.IcmpV4EchoReplyPacket;
import org.pcap4j.packet.IpV4Packet;
import org.pcap4j.packet.IpV4Rfc791Tos;
import org.pcap4j.packet.Packet;
import org.pcap4j.packet.UnknownPacket;
import org.pcap4j.packet.namednumber.EtherType;
import org.pcap4j.packet.namednumber.IcmpV4Code;
import org.pcap4j.packet.namednumber.IcmpV4Type;
import org.pcap4j.packet.namednumber.IpNumber;
import org.pcap4j.packet.namednumber.IpVersion;
import org.pcap4j.util.LinkLayerAddress;
import org.pcap4j.util.MacAddress;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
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
 * ICMP Ping service with Pcap4J raw-socket fast-path and automatic OS CLI /
 * InetAddress fallback when libpcap/Npcap or admin/root privileges are unavailable.
 *
 * @author phat
 */
public class PingService {

    public static final int DEFAULT_COUNT = 10;
    public static final int DEFAULT_TIMEOUT_MS = 1000;
    private static final long INTER_PACKET_DELAY_MS = 200L;

    private static final Pattern RTT_PATTERN =
            Pattern.compile("time[=<]\\s*([0-9]+(?:\\.[0-9]+)?)\\s*ms", Pattern.CASE_INSENSITIVE);
    private static final Pattern TTL_PATTERN =
            Pattern.compile("ttl=(\\d+)", Pattern.CASE_INSENSITIVE);

    public record PingSummary(
            int sent,
            int received,
            double packetLossPercent,
            double minRttMs,
            double avgRttMs,
            double maxRttMs,
            double jitterMs) {
    }

    private final NetworkInfoService networkInfoService = new NetworkInfoService();
    private final ExecutorService executor = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "ping-worker");
        t.setDaemon(true);
        return t;
    });

    public Future<?> ping(
            String host,
            Consumer<PingResult> onPacket,
            Consumer<PingSummary> onSummary) {
        return ping(host, DEFAULT_COUNT, DEFAULT_TIMEOUT_MS, onPacket, onSummary);
    }

    public Future<?> ping(
            String host,
            int count,
            int timeoutMs,
            Consumer<PingResult> onPacket,
            Consumer<PingSummary> onSummary) {

        int effectiveCount = count > 0 ? count : DEFAULT_COUNT;
        int effectiveTimeout = timeoutMs > 0 ? timeoutMs : DEFAULT_TIMEOUT_MS;

        return executor.submit(() -> {
            List<PingResult> results = new ArrayList<>(effectiveCount);
            String targetIp;
            try {
                targetIp = networkInfoService.resolveToIpv4(host);
            } catch (IOException e) {
                for (int seq = 1; seq <= effectiveCount && !Thread.currentThread().isInterrupted(); seq++) {
                    PingResult timeout = PingResult.timeout(seq, host == null ? "" : host.trim());
                    results.add(timeout);
                    if (onPacket != null) {
                        onPacket.accept(timeout);
                    }
                }
                if (onSummary != null) {
                    onSummary.accept(computeSummary(results));
                }
                return;
            }

            boolean usedPcap = tryPcapPing(targetIp, effectiveCount, effectiveTimeout, results, onPacket);
            if (!usedPcap) {
                results.clear();
                runFallbackPing(targetIp, effectiveCount, effectiveTimeout, results, onPacket);
            }

            if (onSummary != null) {
                onSummary.accept(computeSummary(results));
            }
        });
    }

    private boolean tryPcapPing(
            String targetIp,
            int count,
            int timeoutMs,
            List<PingResult> results,
            Consumer<PingResult> onPacket) {
        try {
            InetAddress targetAddr = InetAddress.getByName(targetIp);
            if (targetAddr.isLoopbackAddress() || !(targetAddr instanceof Inet4Address targetIpv4)) {
                return false;
            }

            PcapContext ctx = openPcapContext(targetIpv4, timeoutMs);
            if (ctx == null) {
                return false;
            }

            short identifier = (short) (System.nanoTime() & 0xFFFF);
            byte[] payload = "NetDiagToolPing".getBytes(StandardCharsets.US_ASCII);

            try (PcapHandle handle = ctx.handle()) {
                handle.setFilter("icmp and src host " + targetIp, BpfCompileMode.OPTIMIZE);

                for (int seq = 1; seq <= count; seq++) {
                    if (Thread.currentThread().isInterrupted()) {
                        break;
                    }

                    Packet echoRequest = buildIcmpEchoPacket(
                            ctx.srcMac(),
                            ctx.dstMac(),
                            ctx.srcIp(),
                            targetIpv4,
                            identifier,
                            (short) seq,
                            (byte) 64,
                            payload
                    );

                    long startNs = System.nanoTime();
                    handle.sendPacket(echoRequest);

                    PingResult result = waitForEchoReply(handle, targetIp, identifier, seq, startNs, timeoutMs);
                    results.add(result);
                    if (onPacket != null) {
                        onPacket.accept(result);
                    }

                    if (seq < count && !Thread.currentThread().isInterrupted()) {
                        Thread.sleep(INTER_PACKET_DELAY_MS);
                    }
                }
                return true;
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return true;
        } catch (Throwable t) {
            // Missing libpcap/Npcap, insufficient privileges, or unsupported interface -> fallback
            return false;
        }
    }

    private PingResult waitForEchoReply(
            PcapHandle handle,
            String targetIp,
            short expectedId,
            int expectedSeq,
            long startNs,
            int timeoutMs) throws Exception {

        long deadlineNs = startNs + timeoutMs * 1_000_000L;
        while (System.nanoTime() < deadlineNs && !Thread.currentThread().isInterrupted()) {
            Packet packet = handle.getNextPacket();
            if (packet == null) {
                continue;
            }
            IpV4Packet ipPacket = packet.get(IpV4Packet.class);
            IcmpV4EchoReplyPacket reply = packet.get(IcmpV4EchoReplyPacket.class);
            if (ipPacket != null && reply != null) {
                int id = reply.getHeader().getIdentifier() & 0xFFFF;
                int seq = reply.getHeader().getSequenceNumber() & 0xFFFF;
                if (id == (expectedId & 0xFFFF) && seq == (expectedSeq & 0xFFFF)) {
                    double rttMs = (System.nanoTime() - startNs) / 1_000_000.0;
                    int ttl = ipPacket.getHeader().getTtlAsInt();
                    return PingResult.reply(expectedSeq, targetIp, round2(rttMs), ttl);
                }
            }
        }
        return PingResult.timeout(expectedSeq, targetIp);
    }

    private void runFallbackPing(
            String targetIp,
            int count,
            int timeoutMs,
            List<PingResult> results,
            Consumer<PingResult> onPacket) {

        for (int seq = 1; seq <= count; seq++) {
            if (Thread.currentThread().isInterrupted()) {
                break;
            }

            PingResult result = pingSingleCliOrReachable(targetIp, seq, timeoutMs);
            results.add(result);
            if (onPacket != null) {
                onPacket.accept(result);
            }

            if (seq < count && !Thread.currentThread().isInterrupted()) {
                try {
                    Thread.sleep(INTER_PACKET_DELAY_MS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
    }

    private PingResult pingSingleCliOrReachable(String targetIp, int seq, int timeoutMs) {
        boolean windows = System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
        List<String> cmd = new ArrayList<>();
        if (windows) {
            cmd.add("ping");
            cmd.add("-n");
            cmd.add("1");
            cmd.add("-w");
            cmd.add(Integer.toString(timeoutMs));
            cmd.add(targetIp);
        } else {
            int timeoutSec = Math.max(1, (int) Math.ceil(timeoutMs / 1000.0));
            cmd.add("ping");
            cmd.add("-c");
            cmd.add("1");
            cmd.add("-W");
            cmd.add(Integer.toString(timeoutSec));
            cmd.add(targetIp);
        }

        Process proc = null;
        try {
            long startNs = System.nanoTime();
            ProcessBuilder pb = new ProcessBuilder(cmd);
            pb.redirectErrorStream(true);
            proc = pb.start();

            StringBuilder out = new StringBuilder();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    if (Thread.currentThread().isInterrupted()) {
                        proc.destroyForcibly();
                        return PingResult.timeout(seq, targetIp);
                    }
                    out.append(line).append('\n');
                }
            }

            int exitCode = proc.waitFor();
            double fallbackRtt = (System.nanoTime() - startNs) / 1_000_000.0;

            if (exitCode == 0) {
                String text = out.toString();
                double rttMs = parseRtt(text, fallbackRtt);
                int ttl = parseTtl(text);
                return PingResult.reply(seq, targetIp, round2(rttMs), ttl);
            }
            return PingResult.timeout(seq, targetIp);
        } catch (InterruptedException e) {
            if (proc != null) {
                proc.destroyForcibly();
            }
            Thread.currentThread().interrupt();
            return PingResult.timeout(seq, targetIp);
        } catch (IOException e) {
            // Fallback to InetAddress.isReachable
            return pingReachableFallback(targetIp, seq, timeoutMs);
        }
    }

    private PingResult pingReachableFallback(String targetIp, int seq, int timeoutMs) {
        try {
            InetAddress addr = InetAddress.getByName(targetIp);
            long startNs = System.nanoTime();
            boolean reachable = addr.isReachable(timeoutMs);
            if (reachable) {
                double rttMs = (System.nanoTime() - startNs) / 1_000_000.0;
                return PingResult.reply(seq, targetIp, round2(rttMs), -1);
            }
        } catch (IOException ignored) {
        }
        return PingResult.timeout(seq, targetIp);
    }

    public static PingSummary computeSummary(List<PingResult> results) {
        int sent = results.size();
        if (sent == 0) {
            return new PingSummary(0, 0, 0.0, 0.0, 0.0, 0.0, 0.0);
        }

        List<Double> rtts = new ArrayList<>();
        for (PingResult r : results) {
            if (PingResult.STATUS_REPLY.equals(r.status()) && r.rttMs() >= 0) {
                rtts.add(r.rttMs());
            }
        }

        int received = rtts.size();
        double loss = ((sent - received) * 100.0) / sent;
        if (received == 0) {
            return new PingSummary(sent, 0, round2(loss), 0.0, 0.0, 0.0, 0.0);
        }

        double min = Double.MAX_VALUE;
        double max = Double.MIN_VALUE;
        double sum = 0.0;
        for (double rtt : rtts) {
            min = Math.min(min, rtt);
            max = Math.max(max, rtt);
            sum += rtt;
        }
        double avg = sum / received;

        double jitter = 0.0;
        if (received >= 2) {
            double diffSum = 0.0;
            for (int i = 1; i < received; i++) {
                diffSum += Math.abs(rtts.get(i) - rtts.get(i - 1));
            }
            jitter = diffSum / (received - 1);
        }

        return new PingSummary(sent, received, round2(loss), round2(min), round2(avg), round2(max), round2(jitter));
    }

    private PcapContext openPcapContext(Inet4Address targetIp, int timeoutMs) throws Exception {
        List<PcapNetworkInterface> devs = Pcaps.findAllDevs();
        if (devs == null || devs.isEmpty()) {
            return null;
        }

        Optional<NetworkInfoService.GatewayInfo> gwOpt = networkInfoService.getDefaultGateway();
        String gwMacStr = gwOpt.map(NetworkInfoService.GatewayInfo::mac).orElse("");
        if (gwMacStr.isBlank()) {
            return null;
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
            return null;
        }

        MacAddress dstMac = MacAddress.getByName(gwMacStr);
        PcapHandle handle = chosenNif.openLive(65536, PromiscuousMode.NONPROMISCUOUS, Math.min(timeoutMs, 50));
        return new PcapContext(handle, srcIp, srcMac, dstMac);
    }

    static Packet buildIcmpEchoPacket(
            MacAddress srcMac,
            MacAddress dstMac,
            Inet4Address srcIp,
            Inet4Address dstIp,
            short identifier,
            short sequenceNumber,
            byte ttl,
            byte[] payload) {

        UnknownPacket.Builder payloadBuilder = new UnknownPacket.Builder().rawData(payload);

        IcmpV4EchoPacket.Builder echoBuilder = new IcmpV4EchoPacket.Builder()
                .identifier(identifier)
                .sequenceNumber(sequenceNumber)
                .payloadBuilder(payloadBuilder);

        IcmpV4CommonPacket.Builder icmpBuilder = new IcmpV4CommonPacket.Builder()
                .type(IcmpV4Type.ECHO)
                .code(IcmpV4Code.NO_CODE)
                .payloadBuilder(echoBuilder)
                .correctChecksumAtBuild(true);

        IpV4Packet.Builder ipBuilder = new IpV4Packet.Builder()
                .version(IpVersion.IPV4)
                .tos(IpV4Rfc791Tos.newInstance((byte) 0))
                .ttl(ttl)
                .protocol(IpNumber.ICMPV4)
                .srcAddr(srcIp)
                .dstAddr(dstIp)
                .payloadBuilder(icmpBuilder)
                .correctChecksumAtBuild(true)
                .correctLengthAtBuild(true);

        EthernetPacket.Builder ethBuilder = new EthernetPacket.Builder()
                .dstAddr(dstMac)
                .srcAddr(srcMac)
                .type(EtherType.IPV4)
                .payloadBuilder(ipBuilder)
                .paddingAtBuild(true);

        return ethBuilder.build();
    }

    private static double parseRtt(String text, double fallbackMs) {
        Matcher m = RTT_PATTERN.matcher(text);
        if (m.find()) {
            try {
                return Double.parseDouble(m.group(1));
            } catch (NumberFormatException ignored) {
            }
        }
        return fallbackMs;
    }

    private static int parseTtl(String text) {
        Matcher m = TTL_PATTERN.matcher(text);
        if (m.find()) {
            try {
                return Integer.parseInt(m.group(1));
            } catch (NumberFormatException ignored) {
            }
        }
        return -1;
    }

    private static double round2(double value) {
        return Math.round(value * 100.0) / 100.0;
    }

    private record PcapContext(PcapHandle handle, Inet4Address srcIp, MacAddress srcMac, MacAddress dstMac) {
    }

    public void shutdown() {
        executor.shutdownNow();
    }
}
