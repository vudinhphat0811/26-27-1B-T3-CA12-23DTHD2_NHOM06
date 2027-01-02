package core;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Provides local NIC discovery, forward/reverse DNS resolution,
 * and default gateway / ARP MAC lookup.
 *
 * @author phat
 */
public class NetworkInfoService {

    private static final Pattern IPV4_PATTERN =
            Pattern.compile("\\b((?:\\d{1,3}\\.){3}\\d{1,3})\\b");
    private static final Pattern MAC_PATTERN =
            Pattern.compile("\\b([0-9a-fA-F]{2}[:-](?:[0-9a-fA-F]{2}[:-]){4}[0-9a-fA-F]{2})\\b");

    public record NicInfo(String name, String displayName, String ipv4, String mac) {
    }

    public record GatewayInfo(String ip, String mac, String interfaceName) {
    }

    public List<NicInfo> getActiveInterfaces() {
        List<NicInfo> list = new ArrayList<>();
        try {
            Enumeration<NetworkInterface> interfaces = NetworkInterface.getNetworkInterfaces();
            if (interfaces == null) {
                return list;
            }
            for (NetworkInterface nif : Collections.list(interfaces)) {
                if (!nif.isUp()) {
                    continue;
                }
                String mac = formatMac(nif.getHardwareAddress());
                for (InetAddress addr : Collections.list(nif.getInetAddresses())) {
                    if (addr instanceof Inet4Address) {
                        list.add(new NicInfo(
                                nif.getName(),
                                nif.getDisplayName(),
                                addr.getHostAddress(),
                                mac
                        ));
                    }
                }
            }
        } catch (SocketException ignored) {
        }
        return list;
    }

    public String resolveToIpv4(String host) throws UnknownHostException {
        if (host == null || host.isBlank()) {
            throw new UnknownHostException("Host is empty");
        }
        String trimmed = host.trim();
        InetAddress[] all = InetAddress.getAllByName(trimmed);
        for (InetAddress addr : all) {
            if (addr instanceof Inet4Address) {
                return addr.getHostAddress();
            }
        }
        return all[0].getHostAddress();
    }

    public String reverseDns(String ip) {
        if (ip == null || ip.isBlank() || "*".equals(ip.trim())) {
            return "";
        }
        try {
            String trimmed = ip.trim();
            InetAddress addr = InetAddress.getByName(trimmed);
            String hostName = addr.getCanonicalHostName();
            if (hostName == null || hostName.equalsIgnoreCase(trimmed)) {
                return "";
            }
            return hostName;
        } catch (UnknownHostException e) {
            return "";
        }
    }

    public Optional<GatewayInfo> getDefaultGateway() {
        boolean windows = isWindows();
        if (windows) {
            return getWindowsDefaultGateway();
        }
        return getLinuxDefaultGateway();
    }

    public String getDefaultGatewayMac() {
        return getDefaultGateway().map(GatewayInfo::mac).orElse("");
    }

    private Optional<GatewayInfo> getLinuxDefaultGateway() {
        List<String> lines = runCommand("ip", "route", "show", "default");
        String gwIp = "";
        String dev = "";
        for (String line : lines) {
            if (line.startsWith("default")) {
                String[] tokens = line.trim().split("\\s+");
                for (int i = 0; i < tokens.length - 1; i++) {
                    if ("via".equals(tokens[i])) {
                        gwIp = tokens[i + 1];
                    } else if ("dev".equals(tokens[i])) {
                        dev = tokens[i + 1];
                    }
                }
                if (!gwIp.isEmpty()) {
                    break;
                }
            }
        }
        if (gwIp.isEmpty()) {
            return Optional.empty();
        }

        String mac = lookupArpMacLinux(gwIp);
        if (mac.isEmpty()) {
            mac = lookupArpTable(gwIp);
        }
        return Optional.of(new GatewayInfo(gwIp, mac, dev));
    }

    private Optional<GatewayInfo> getWindowsDefaultGateway() {
        List<String> lines = runCommand("cmd.exe", "/c", "route print 0.0.0.0");
        String gwIp = "";
        for (String line : lines) {
            String trimmed = line.trim();
            if (trimmed.startsWith("0.0.0.0")) {
                String[] tokens = trimmed.split("\\s+");
                if (tokens.length >= 3 && IPV4_PATTERN.matcher(tokens[2]).matches()) {
                    gwIp = tokens[2];
                    break;
                }
            }
        }
        if (gwIp.isEmpty()) {
            return Optional.empty();
        }
        String mac = lookupArpTable(gwIp);
        return Optional.of(new GatewayInfo(gwIp, mac, ""));
    }

    private String lookupArpMacLinux(String ip) {
        List<String> lines = runCommand("ip", "neigh", "show", ip);
        for (String line : lines) {
            Matcher m = MAC_PATTERN.matcher(line);
            if (m.find()) {
                return m.group(1).toLowerCase(Locale.ROOT);
            }
        }
        return "";
    }

    private String lookupArpTable(String ip) {
        List<String> lines = runCommand("arp", "-a", ip);
        if (lines.isEmpty()) {
            lines = runCommand("arp", "-a");
        }
        for (String line : lines) {
            if (line.contains(ip)) {
                Matcher m = MAC_PATTERN.matcher(line);
                if (m.find()) {
                    return m.group(1).replace('-', ':').toLowerCase(Locale.ROOT);
                }
            }
        }
        return "";
    }

    private List<String> runCommand(String... command) {
        List<String> output = new ArrayList<>();
        ProcessBuilder pb = new ProcessBuilder(command);
        pb.redirectErrorStream(true);
        try {
            Process proc = pb.start();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    output.add(line);
                }
            }
            proc.waitFor();
        } catch (IOException e) {
            // Command unavailable
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        return output;
    }

    private static String formatMac(byte[] macBytes) {
        if (macBytes == null || macBytes.length == 0) {
            return "";
        }
        StringBuilder sb = new StringBuilder(macBytes.length * 3 - 1);
        for (int i = 0; i < macBytes.length; i++) {
            if (i > 0) {
                sb.append(':');
            }
            sb.append(String.format("%02x", macBytes[i] & 0xFF));
        }
        return sb.toString();
    }

    private static boolean isWindows() {
        return System.getProperty("os.name", "").toLowerCase(Locale.ROOT).contains("win");
    }
}
