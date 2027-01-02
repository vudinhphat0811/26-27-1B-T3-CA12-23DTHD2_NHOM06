package core;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import model.PortResult;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/**
 * Exports scan results to UTF-8 CSV and pretty-printed JSON using Gson.
 *
 * @author phat
 */
public class ReportExporter {

    private static final DateTimeFormatter ISO_FORMATTER =
            DateTimeFormatter.ISO_OFFSET_DATE_TIME.withZone(ZoneId.systemDefault());

    private static final Gson GSON = new GsonBuilder()
            .setPrettyPrinting()
            .disableHtmlEscaping()
            .create();

    private ReportExporter() {
    }

    public record PortReportEntry(
            String timestamp,
            String target,
            int port,
            String status,
            String banner) {
    }

    public static void exportCsv(Path filePath, String targetIp, List<PortResult> results) throws IOException {
        String timestamp = ISO_FORMATTER.format(Instant.now());
        try (BufferedWriter writer = Files.newBufferedWriter(filePath, StandardCharsets.UTF_8)) {
            writer.write("timestamp,target,port,status,banner");
            writer.newLine();
            for (PortResult result : results) {
                writer.write(escapeCsv(timestamp));
                writer.write(',');
                writer.write(escapeCsv(targetIp));
                writer.write(',');
                writer.write(Integer.toString(result.port()));
                writer.write(',');
                writer.write(escapeCsv(result.status()));
                writer.write(',');
                writer.write(escapeCsv(result.banner()));
                writer.newLine();
            }
        }
    }

    public static void exportJson(Path filePath, String targetIp, List<PortResult> results) throws IOException {
        String timestamp = ISO_FORMATTER.format(Instant.now());
        List<PortReportEntry> entries = new ArrayList<>(results.size());
        for (PortResult result : results) {
            entries.add(new PortReportEntry(
                    timestamp,
                    targetIp,
                    result.port(),
                    result.status(),
                    result.banner() == null ? "" : result.banner()
            ));
        }
        try (BufferedWriter writer = Files.newBufferedWriter(filePath, StandardCharsets.UTF_8)) {
            GSON.toJson(entries, writer);
        }
    }

    private static String escapeCsv(String value) {
        if (value == null) {
            return "";
        }
        boolean needsQuotes = value.indexOf(',') >= 0
                || value.indexOf('"') >= 0
                || value.indexOf('\n') >= 0
                || value.indexOf('\r') >= 0;
        if (!needsQuotes) {
            return value;
        }
        return '"' + value.replace("\"", "\"\"") + '"';
    }
}
