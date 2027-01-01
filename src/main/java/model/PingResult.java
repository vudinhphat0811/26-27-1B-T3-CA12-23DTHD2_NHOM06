package model;

import java.time.Instant;

/**
 * Result of a single ICMP/fallback ping probe.
 *
 * @author phat
 */
public record PingResult(
        int seq,
        String targetIp,
        double rttMs,
        int ttl,
        String status,
        Instant timestamp) {

    public static final String STATUS_REPLY = "REPLY";
    public static final String STATUS_TIMEOUT = "TIMEOUT";

    public static PingResult reply(int seq, String targetIp, double rttMs, int ttl) {
        return new PingResult(seq, targetIp, rttMs, ttl, STATUS_REPLY, Instant.now());
    }

    public static PingResult timeout(int seq, String targetIp) {
        return new PingResult(seq, targetIp, -1.0, -1, STATUS_TIMEOUT, Instant.now());
    }
}
