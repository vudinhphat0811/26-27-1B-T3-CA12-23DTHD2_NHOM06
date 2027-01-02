package ui;

import config.AllowlistGuard;
import core.NetworkInfoService;
import core.PingService;
import core.PortScannerService;
import core.ReportExporter;
import core.TracerouteService;
import javafx.application.Platform;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.collections.transformation.FilteredList;
import javafx.collections.transformation.SortedList;
import javafx.fxml.FXML;
import javafx.scene.control.Alert;
import javafx.scene.control.Button;
import javafx.scene.control.CheckBox;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressBar;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import model.HopResult;
import model.PingResult;
import model.PortResult;

import java.io.File;
import java.io.IOException;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Future;

/**
 * Main JavaFX controller for NetDiagTool.
 *
 * @author phat
 */
public class MainController {

    private static final int MIN_PORT = 1;
    private static final int MAX_PORT = 65535;
    private static final int MIN_TIMEOUT_MS = 300;
    private static final int MAX_TIMEOUT_MS = 1000;
    private static final DateTimeFormatter TIME_FORMATTER =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    // Top bar
    @FXML
    private TextField hostField;
    @FXML
    private Label statusLabel;

    // Port Scanner tab
    @FXML
    private TextField startPortField;
    @FXML
    private TextField endPortField;
    @FXML
    private TextField timeoutField;
    @FXML
    private Button scanButton;
    @FXML
    private Button stopScanButton;
    @FXML
    private CheckBox openOnlyCheckBox;
    @FXML
    private ProgressBar scanProgressBar;
    @FXML
    private Label scanProgressLabel;
    @FXML
    private Button exportCsvButton;
    @FXML
    private Button exportJsonButton;
    @FXML
    private TableView<PortResult> scanTableView;
    @FXML
    private TableColumn<PortResult, Number> portColumn;
    @FXML
    private TableColumn<PortResult, String> statusColumn;
    @FXML
    private TableColumn<PortResult, String> bannerColumn;

    // Ping tab
    @FXML
    private TextField pingCountField;
    @FXML
    private TextField pingTimeoutField;
    @FXML
    private Button pingStartButton;
    @FXML
    private Button pingStopButton;
    @FXML
    private Label pingSummaryLabel;
    @FXML
    private TableView<PingResult> pingTableView;
    @FXML
    private TableColumn<PingResult, Number> pingSeqColumn;
    @FXML
    private TableColumn<PingResult, String> pingTargetColumn;
    @FXML
    private TableColumn<PingResult, String> pingRttColumn;
    @FXML
    private TableColumn<PingResult, String> pingTtlColumn;
    @FXML
    private TableColumn<PingResult, String> pingStatusColumn;
    @FXML
    private TableColumn<PingResult, String> pingTimeColumn;

    // Traceroute tab
    @FXML
    private TextField maxHopsField;
    @FXML
    private TextField traceTimeoutField;
    @FXML
    private Button traceButton;
    @FXML
    private Button traceStopButton;
    @FXML
    private TableView<HopResult> traceTableView;
    @FXML
    private TableColumn<HopResult, Number> hopTtlColumn;
    @FXML
    private TableColumn<HopResult, String> hopIpColumn;
    @FXML
    private TableColumn<HopResult, String> hopHostnameColumn;
    @FXML
    private TableColumn<HopResult, String> hopRttColumn;
    @FXML
    private TableColumn<HopResult, String> hopStatusColumn;

    // Network Info tab
    @FXML
    private Button refreshInfoButton;
    @FXML
    private Button dnsLookupButton;
    @FXML
    private Label gatewayInfoLabel;
    @FXML
    private Label dnsResultLabel;
    @FXML
    private TableView<NetworkInfoService.NicInfo> nicTableView;
    @FXML
    private TableColumn<NetworkInfoService.NicInfo, String> nicNameColumn;
    @FXML
    private TableColumn<NetworkInfoService.NicInfo, String> nicDisplayColumn;
    @FXML
    private TableColumn<NetworkInfoService.NicInfo, String> nicIpColumn;
    @FXML
    private TableColumn<NetworkInfoService.NicInfo, String> nicMacColumn;

    // Services
    private final PortScannerService portScannerService = new PortScannerService();
    private final PingService pingService = new PingService();
    private final TracerouteService tracerouteService = new TracerouteService();
    private final NetworkInfoService networkInfoService = new NetworkInfoService();

    // Table backing lists
    private final ObservableList<PortResult> allScanResults = FXCollections.observableArrayList();
    private FilteredList<PortResult> filteredScanResults;
    private final ObservableList<PingResult> pingResults = FXCollections.observableArrayList();
    private final ObservableList<HopResult> traceResults = FXCollections.observableArrayList();
    private final ObservableList<NetworkInfoService.NicInfo> nicResults = FXCollections.observableArrayList();

    // Active task futures
    private Future<?> currentScanFuture;
    private Future<?> currentPingFuture;
    private Future<?> currentTraceFuture;
    private String lastScannedTargetIp = "";

    @FXML
    private void initialize() {
        statusLabel.setText("Ready");
        initPortScannerTable();
        initPingTable();
        initTracerouteTable();
        initNetworkInfoTable();
        handleRefreshNetworkInfo();
    }

    private void initPortScannerTable() {
        portColumn.setCellValueFactory(cell -> new SimpleIntegerProperty(cell.getValue().port()));
        statusColumn.setCellValueFactory(cell -> new SimpleStringProperty(cell.getValue().status()));
        bannerColumn.setCellValueFactory(cell -> new SimpleStringProperty(cell.getValue().banner()));

        filteredScanResults = new FilteredList<>(allScanResults, p -> true);
        openOnlyCheckBox.selectedProperty().addListener((obs, oldVal, showOpenOnly) ->
                filteredScanResults.setPredicate(result ->
                        !showOpenOnly || "OPEN".equalsIgnoreCase(result.status())));

        SortedList<PortResult> sortedResults = new SortedList<>(filteredScanResults);
        sortedResults.setComparator(Comparator.comparingInt(PortResult::port));
        scanTableView.setItems(sortedResults);
    }

    private void initPingTable() {
        pingSeqColumn.setCellValueFactory(cell -> new SimpleIntegerProperty(cell.getValue().seq()));
        pingTargetColumn.setCellValueFactory(cell -> new SimpleStringProperty(cell.getValue().targetIp()));
        pingRttColumn.setCellValueFactory(cell -> {
            double rtt = cell.getValue().rttMs();
            return new SimpleStringProperty(rtt >= 0 ? String.format("%.2f", rtt) : "*");
        });
        pingTtlColumn.setCellValueFactory(cell -> {
            int ttl = cell.getValue().ttl();
            return new SimpleStringProperty(ttl > 0 ? Integer.toString(ttl) : "-");
        });
        pingStatusColumn.setCellValueFactory(cell -> new SimpleStringProperty(cell.getValue().status()));
        pingTimeColumn.setCellValueFactory(cell ->
                new SimpleStringProperty(TIME_FORMATTER.format(cell.getValue().timestamp())));
        pingTableView.setItems(pingResults);
    }

    private void initTracerouteTable() {
        hopTtlColumn.setCellValueFactory(cell -> new SimpleIntegerProperty(cell.getValue().ttl()));
        hopIpColumn.setCellValueFactory(cell -> new SimpleStringProperty(cell.getValue().ip()));
        hopHostnameColumn.setCellValueFactory(cell -> new SimpleStringProperty(cell.getValue().hostname()));
        hopRttColumn.setCellValueFactory(cell -> {
            double rtt = cell.getValue().rttMs();
            return new SimpleStringProperty(rtt >= 0 ? String.format("%.2f", rtt) : "*");
        });
        hopStatusColumn.setCellValueFactory(cell -> new SimpleStringProperty(cell.getValue().status()));
        traceTableView.setItems(traceResults);
    }

    private void initNetworkInfoTable() {
        nicNameColumn.setCellValueFactory(cell -> new SimpleStringProperty(cell.getValue().name()));
        nicDisplayColumn.setCellValueFactory(cell -> new SimpleStringProperty(cell.getValue().displayName()));
        nicIpColumn.setCellValueFactory(cell -> new SimpleStringProperty(cell.getValue().ipv4()));
        nicMacColumn.setCellValueFactory(cell -> new SimpleStringProperty(cell.getValue().mac()));
        nicTableView.setItems(nicResults);
    }

    @FXML
    private void handlePortScan() {
        String host = hostField.getText() == null ? "" : hostField.getText().trim();
        if (host.isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Invalid Target", "Please enter a target host or IP address.");
            return;
        }

        if (!AllowlistGuard.isAllowed(host)) {
            showAlert(
                    Alert.AlertType.ERROR,
                    "Target Blocked by Allowlist",
                    "Scanning external or unresolvable targets is blocked.\n"
                            + "Only localhost (127.0.0.0/8) and private LAN (RFC 1918: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16) are allowed."
            );
            statusLabel.setText("Blocked target: " + host);
            return;
        }

        int startPort;
        int endPort;
        int timeoutMs;
        try {
            startPort = Integer.parseInt(startPortField.getText().trim());
            endPort = Integer.parseInt(endPortField.getText().trim());
            timeoutMs = Integer.parseInt(timeoutField.getText().trim());
        } catch (NumberFormatException e) {
            showAlert(Alert.AlertType.WARNING, "Invalid Input", "Ports and timeout must be valid integers.");
            return;
        }

        if (startPort < MIN_PORT || endPort > MAX_PORT || startPort > endPort) {
            showAlert(
                    Alert.AlertType.WARNING,
                    "Invalid Port Range",
                    "Port range must be within 1–65535 and Start Port <= End Port."
            );
            return;
        }

        if (timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS) {
            showAlert(
                    Alert.AlertType.WARNING,
                    "Invalid Timeout",
                    "Connection timeout must be between 300 and 1000 ms."
            );
            return;
        }

        lastScannedTargetIp = AllowlistGuard.resolveIp(host);
        allScanResults.clear();
        int totalPorts = endPort - startPort + 1;

        scanButton.setDisable(true);
        stopScanButton.setDisable(false);
        scanProgressBar.setProgress(0.0);
        scanProgressLabel.setText("0 / " + totalPorts + " ports");
        statusLabel.setText("Scanning " + lastScannedTargetIp + " (" + startPort + "-" + endPort + ")...");

        currentScanFuture = portScannerService.scanRange(
                lastScannedTargetIp,
                startPort,
                endPort,
                timeoutMs,
                batch -> Platform.runLater(() -> allScanResults.addAll(batch)),
                (completed, total) -> Platform.runLater(() -> {
                    double progress = total > 0 ? (double) completed / total : 0.0;
                    scanProgressBar.setProgress(progress);
                    scanProgressLabel.setText(completed + " / " + total + " ports");
                }),
                cancelled -> Platform.runLater(() -> {
                    scanButton.setDisable(false);
                    stopScanButton.setDisable(true);
                    currentScanFuture = null;
                    if (cancelled) {
                        statusLabel.setText("Scan stopped");
                    } else {
                        scanProgressBar.setProgress(1.0);
                        long openCount = allScanResults.stream()
                                .filter(r -> "OPEN".equalsIgnoreCase(r.status()))
                                .count();
                        statusLabel.setText("Scan complete (" + openCount + " OPEN)");
                    }
                })
        );
    }

    @FXML
    private void handleStopPortScan() {
        if (currentScanFuture != null) {
            currentScanFuture.cancel(true);
            stopScanButton.setDisable(true);
            statusLabel.setText("Stopping scan...");
        }
    }

    @FXML
    private void handleExportCsv() {
        exportReport(true);
    }

    @FXML
    private void handleExportJson() {
        exportReport(false);
    }

    private void exportReport(boolean csv) {
        List<PortResult> rowsToExport = List.copyOf(scanTableView.getItems());
        if (rowsToExport.isEmpty()) {
            showAlert(Alert.AlertType.INFORMATION, "Nothing to Export", "There are no scan results to export.");
            return;
        }

        FileChooser chooser = new FileChooser();
        chooser.setTitle(csv ? "Export Port Scan Report (CSV)" : "Export Port Scan Report (JSON)");
        chooser.setInitialFileName(csv ? "port-scan-report.csv" : "port-scan-report.json");
        chooser.getExtensionFilters().add(
                csv
                        ? new FileChooser.ExtensionFilter("CSV Files (*.csv)", "*.csv")
                        : new FileChooser.ExtensionFilter("JSON Files (*.json)", "*.json")
        );

        Window owner = scanTableView.getScene() != null ? scanTableView.getScene().getWindow() : null;
        File file = chooser.showSaveDialog(owner);
        if (file == null) {
            return;
        }

        String target = lastScannedTargetIp.isEmpty()
                ? AllowlistGuard.resolveIp(hostField.getText())
                : lastScannedTargetIp;

        try {
            if (csv) {
                ReportExporter.exportCsv(file.toPath(), target, rowsToExport);
            } else {
                ReportExporter.exportJson(file.toPath(), target, rowsToExport);
            }
            statusLabel.setText("Exported " + rowsToExport.size() + " rows to " + file.getName());
        } catch (IOException e) {
            showAlert(Alert.AlertType.ERROR, "Export Failed", "Could not write report: " + e.getMessage());
        }
    }

    @FXML
    private void handlePing() {
        String host = hostField.getText() == null ? "" : hostField.getText().trim();
        if (host.isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Invalid Target", "Please enter a target host or IP address.");
            return;
        }

        int count;
        int timeoutMs;
        try {
            count = Integer.parseInt(pingCountField.getText().trim());
            timeoutMs = Integer.parseInt(pingTimeoutField.getText().trim());
        } catch (NumberFormatException e) {
            showAlert(Alert.AlertType.WARNING, "Invalid Input", "Ping count and timeout must be valid integers.");
            return;
        }

        if (count <= 0 || timeoutMs < 100) {
            showAlert(Alert.AlertType.WARNING, "Invalid Input", "Count must be > 0 and timeout >= 100 ms.");
            return;
        }

        pingResults.clear();
        pingSummaryLabel.setText("Pinging " + host + "...");
        pingStartButton.setDisable(true);
        pingStopButton.setDisable(false);
        statusLabel.setText("Pinging " + host + "...");

        currentPingFuture = pingService.ping(
                host,
                count,
                timeoutMs,
                result -> Platform.runLater(() -> pingResults.add(result)),
                summary -> Platform.runLater(() -> {
                    pingStartButton.setDisable(false);
                    pingStopButton.setDisable(true);
                    currentPingFuture = null;
                    pingSummaryLabel.setText(String.format(
                            "Sent: %d | Received: %d | Loss: %.1f%% | Min/Avg/Max: %.2f / %.2f / %.2f ms | Jitter: %.2f ms",
                            summary.sent(),
                            summary.received(),
                            summary.packetLossPercent(),
                            summary.minRttMs(),
                            summary.avgRttMs(),
                            summary.maxRttMs(),
                            summary.jitterMs()
                    ));
                    statusLabel.setText("Ping finished (" + summary.received() + "/" + summary.sent() + ")");
                })
        );
    }

    @FXML
    private void handleStopPing() {
        if (currentPingFuture != null) {
            currentPingFuture.cancel(true);
            pingStopButton.setDisable(true);
            statusLabel.setText("Stopping ping...");
        }
    }

    @FXML
    private void handleTraceroute() {
        String host = hostField.getText() == null ? "" : hostField.getText().trim();
        if (host.isEmpty()) {
            showAlert(Alert.AlertType.WARNING, "Invalid Target", "Please enter a target host or IP address.");
            return;
        }

        int maxHops;
        int timeoutMs;
        try {
            maxHops = Integer.parseInt(maxHopsField.getText().trim());
            timeoutMs = Integer.parseInt(traceTimeoutField.getText().trim());
        } catch (NumberFormatException e) {
            showAlert(Alert.AlertType.WARNING, "Invalid Input", "Max hops and timeout must be valid integers.");
            return;
        }

        if (maxHops <= 0 || maxHops > 64 || timeoutMs < 500) {
            showAlert(Alert.AlertType.WARNING, "Invalid Input", "Max hops must be 1–64 and timeout >= 500 ms.");
            return;
        }

        traceResults.clear();
        traceButton.setDisable(true);
        traceStopButton.setDisable(false);
        statusLabel.setText("Tracing route to " + host + "...");

        currentTraceFuture = tracerouteService.trace(
                host,
                maxHops,
                timeoutMs,
                hop -> Platform.runLater(() -> traceResults.add(hop)),
                () -> Platform.runLater(() -> {
                    traceButton.setDisable(false);
                    traceStopButton.setDisable(true);
                    currentTraceFuture = null;
                    statusLabel.setText("Traceroute finished (" + traceResults.size() + " hops)");
                })
        );
    }

    @FXML
    private void handleStopTraceroute() {
        if (currentTraceFuture != null) {
            currentTraceFuture.cancel(true);
            traceStopButton.setDisable(true);
            statusLabel.setText("Stopping traceroute...");
        }
    }

    @FXML
    private void handleRefreshNetworkInfo() {
        List<NetworkInfoService.NicInfo> nics = networkInfoService.getActiveInterfaces();
        nicResults.setAll(nics);

        Optional<NetworkInfoService.GatewayInfo> gwOpt = networkInfoService.getDefaultGateway();
        if (gwOpt.isPresent()) {
            NetworkInfoService.GatewayInfo gw = gwOpt.get();
            String mac = gw.mac().isEmpty() ? "N/A" : gw.mac();
            String iface = gw.interfaceName().isEmpty() ? "" : " (" + gw.interfaceName() + ")";
            gatewayInfoLabel.setText("Default Gateway: " + gw.ip() + " | MAC: " + mac + iface);
        } else {
            gatewayInfoLabel.setText("Default Gateway: N/A");
        }
    }

    @FXML
    private void handleDnsLookup() {
        String host = hostField.getText() == null ? "" : hostField.getText().trim();
        if (host.isEmpty()) {
            dnsResultLabel.setText("DNS Lookup: Please enter a host.");
            return;
        }
        try {
            String ipv4 = networkInfoService.resolveToIpv4(host);
            String ptr = networkInfoService.reverseDns(ipv4);
            dnsResultLabel.setText("DNS Lookup: " + host + " -> IPv4: " + ipv4
                    + (ptr.isEmpty() ? "" : " | PTR: " + ptr));
        } catch (IOException e) {
            dnsResultLabel.setText("DNS Lookup failed for " + host + ": " + e.getMessage());
        }
    }

    private void showAlert(Alert.AlertType type, String title, String content) {
        Alert alert = new Alert(type);
        alert.setTitle(title);
        alert.setHeaderText(null);
        alert.setContentText(content);
        alert.showAndWait();
    }

    public void shutdown() {
        if (currentScanFuture != null) {
            currentScanFuture.cancel(true);
        }
        if (currentPingFuture != null) {
            currentPingFuture.cancel(true);
        }
        if (currentTraceFuture != null) {
            currentTraceFuture.cancel(true);
        }
        portScannerService.shutdown();
        pingService.shutdown();
        tracerouteService.shutdown();
    }
}
