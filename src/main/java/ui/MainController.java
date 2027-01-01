package ui;

import config.AllowlistGuard;
import core.PortScannerService;
import core.ReportExporter;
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
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;
import javafx.stage.FileChooser;
import javafx.stage.Window;
import model.PortResult;

import java.io.File;
import java.io.IOException;
import java.util.Comparator;
import java.util.List;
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

    @FXML
    private TextField hostField;

    @FXML
    private Label statusLabel;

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

    @FXML
    private Button pingStartButton;

    @FXML
    private TextArea pingOutputArea;

    @FXML
    private Button traceButton;

    @FXML
    private TextArea traceOutputArea;

    @FXML
    private Button refreshInfoButton;

    @FXML
    private TextArea networkInfoArea;

    private final PortScannerService portScannerService = new PortScannerService();
    private final ObservableList<PortResult> allScanResults = FXCollections.observableArrayList();
    private FilteredList<PortResult> filteredScanResults;
    private Future<?> currentScanFuture;
    private String lastScannedTargetIp = "";

    @FXML
    private void initialize() {
        statusLabel.setText("Ready");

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
        pingOutputArea.appendText("[TODO] Ping " + hostField.getText() + System.lineSeparator());
    }

    @FXML
    private void handleTraceroute() {
        traceOutputArea.appendText("[TODO] Traceroute " + hostField.getText() + System.lineSeparator());
    }

    @FXML
    private void handleRefreshNetworkInfo() {
        networkInfoArea.setText("[TODO] Local network info" + System.lineSeparator());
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
        portScannerService.shutdown();
    }
}
