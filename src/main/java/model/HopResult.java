package model;

/**
 * Result of a single traceroute hop.
 *
 * @author phat
 */
public record HopResult(
        int ttl,
        String ip,
        String hostname,
        double rttMs,
        String status) {

    public static final String STATUS_OK = "OK";
    public static final String STATUS_TIMEOUT = "TIMEOUT";

    public static HopResult ok(int ttl, String ip, String hostname, double rttMs) {
        return new HopResult(ttl, ip, hostname == null ? "" : hostname, rttMs, STATUS_OK);
    }

    public static HopResult timeout(int ttl) {
        return new HopResult(ttl, "*", "", -1.0, STATUS_TIMEOUT);
    }
}
