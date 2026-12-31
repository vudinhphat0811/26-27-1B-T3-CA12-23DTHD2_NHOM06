package ui;

import javafx.fxml.FXML;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextArea;
import javafx.scene.control.TextField;

/**
 * Controller skeleton for MainView.fxml.
 *
 * @author phat
 */
public class MainController {

    @FXML
    private TextField hostField;

    @FXML
    private Label statusLabel;

    @FXML
    private Button pingStartButton;

    @FXML
    private TextArea pingOutputArea;

    @FXML
    private TextField startPortField;

    @FXML
    private TextField endPortField;

    @FXML
    private Button scanButton;

    @FXML
    private TextArea scanOutputArea;

    @FXML
    private Button traceButton;

    @FXML
    private TextArea traceOutputArea;

    @FXML
    private Button refreshInfoButton;

    @FXML
    private TextArea networkInfoArea;

    @FXML
    private void initialize() {
        statusLabel.setText("Ready");
    }

    @FXML
    private void handlePing() {
        pingOutputArea.appendText("[TODO] Ping " + hostField.getText() + System.lineSeparator());
    }

    @FXML
    private void handlePortScan() {
        scanOutputArea.appendText("[TODO] Scan " + hostField.getText()
                + " (" + startPortField.getText() + "-" + endPortField.getText() + ")"
                + System.lineSeparator());
    }

    @FXML
    private void handleTraceroute() {
        traceOutputArea.appendText("[TODO] Traceroute " + hostField.getText() + System.lineSeparator());
    }

    @FXML
    private void handleRefreshNetworkInfo() {
        networkInfoArea.setText("[TODO] Local network info" + System.lineSeparator());
    }

    public void shutdown() {
        // TODO: shutdown background services/executors cleanly
    }
}
