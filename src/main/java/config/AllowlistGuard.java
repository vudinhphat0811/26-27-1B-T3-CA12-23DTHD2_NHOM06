package config;

import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Guards scan targets so only localhost and RFC 1918 private LAN addresses are allowed.
 *
 * @author phat
 */
public class AllowlistGuard {

    private AllowlistGuard() {
    }

    public static boolean isAllowed(String host) {
        if (host == null || host.isBlank()) {
            return false;
        }
        try {
            InetAddress addr = InetAddress.getByName(host.trim());
            return isAllowedAddress(addr);
        } catch (UnknownHostException e) {
            return false;
        }
    }

    public static String resolveIp(String host) {
        if (host == null || host.isBlank()) {
            return "";
        }
        try {
            return InetAddress.getByName(host.trim()).getHostAddress();
        } catch (UnknownHostException e) {
            return host.trim();
        }
    }

    private static boolean isAllowedAddress(InetAddress addr) {
        if (addr.isLoopbackAddress()) {
            return true;
        }
        if (addr instanceof Inet4Address) {
            byte[] b = addr.getAddress();
            int b0 = b[0] & 0xFF;
            int b1 = b[1] & 0xFF;

            // 127.0.0.0/8 (localhost)
            if (b0 == 127) {
                return true;
            }
            // 10.0.0.0/8 (RFC 1918)
            if (b0 == 10) {
                return true;
            }
            // 172.16.0.0/12 (RFC 1918)
            if (b0 == 172 && b1 >= 16 && b1 <= 31) {
                return true;
            }
            // 192.168.0.0/16 (RFC 1918)
            if (b0 == 192 && b1 == 168) {
                return true;
            }
            return false;
        }
        return addr.isSiteLocalAddress();
    }
}
