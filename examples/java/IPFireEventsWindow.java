/*
#############################################################################
# IPFire API v2 - An API for the IPFire firewall                            #
# Copyright (C) 2026 FMainz                                                 #
#                                                                           #
# SPDX-License-Identifier: GPL-3.0-only                                     #
#                                                                           #
# This program is free software: you can redistribute it and/or modify      #
# it under the terms of the GNU General Public License, version 3,          #
# as published by the Free Software Foundation.                             #
#                                                                           #
# This program is distributed in the hope that it will be useful,           #
# but WITHOUT ANY WARRANTY; without even the implied warranty of            #
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the              #
# GNU General Public License for more details.                              #
#                                                                           #
# You should have received a copy of the GNU General Public License         #
# along with this program. If not, see <https://www.gnu.org/licenses/>.     #
#############################################################################
*/

import java.awt.BorderLayout;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.http.WebSocket;
import java.net.http.WebSocketHandshakeException;
import java.text.ParseException;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeoutException;
import java.util.function.Consumer;
import javax.net.ssl.SSLException;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JFrame;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JPasswordField;
import javax.swing.JCheckBox;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextField;
import javax.swing.JTextPane;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.SwingWorker;
import javax.swing.Timer;
import javax.swing.filechooser.FileNameExtensionFilter;
import javax.swing.text.AbstractDocument;
import javax.swing.text.BadLocationException;
import javax.swing.text.LabelView;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledEditorKit;
import javax.swing.text.View;
import javax.swing.text.ViewFactory;

final class IPFireEventsWindow extends JPanel {
    private static final long serialVersionUID = 1L;
    private static final int DEFAULT_PORT = 8444;
    private static final int OUTPUT_LIMIT = 100_000;
    private static final DateTimeFormatter LOG_TIME = DateTimeFormatter.ofPattern("HH:mm:ss", Locale.ROOT);
    // Keep the timestamp beside the start of the message when the text wraps.
    private static final String COLUMN_GAP = "\u00a0\u00a0";
    // Keep JSON strings intact so brackets inside strings do not affect the nesting depth.
    private static final java.util.regex.Pattern JSON_TOKEN =
        java.util.regex.Pattern.compile("\"(?:[^\"\\\\]|\\\\.)*+\"|[{}\\[\\]:,]");

    private final JTextField address = new JTextField(32);
    private final JSpinner port = new JSpinner(new SpinnerNumberModel(DEFAULT_PORT, 1, 65535, 1));
    private final JComboBox<String> protocol = new JComboBox<>(new String[] {"wss"});
    private final JTextField certificate = new JTextField(32);
    private final JPasswordField token = new JPasswordField(32);
    private final JButton browse = new JButton("Auswählen …");
    private final JButton pasteToken = new JButton("Einfügen");
    private final JButton toggle = new JButton("Verbinden");
    private final JLabel status = new JLabel("Getrennt");
    private final JTextPane output = new JTextPane();
    private final SimpleAttributeSet logParagraph = new SimpleAttributeSet();
    private final SimpleAttributeSet logFirstParagraph = new SimpleAttributeSet();
    private final Deque<Integer> logEntryLengths = new ArrayDeque<>();
    private final JCheckBox allTopics = new JCheckBox("Alle verfügbaren", true);
    private final JCheckBox systemTopic = new JCheckBox("System");
    private final JCheckBox redTopic = new JCheckBox("RED-Status");
    private final JCheckBox trafficTopic = new JCheckBox("Verkehr");
    private final JCheckBox networkTopic = new JCheckBox("Netzwerk");
    private final JCheckBox dhcpTopic = new JCheckBox("DHCP");
    private final JCheckBox servicesTopic = new JCheckBox("Dienste");
    private final JCheckBox addonsTopic = new JCheckBox("Add-ons");
    private final JCheckBox updatesTopic = new JCheckBox("Updates");
    private final JCheckBox vpnTopic = new JCheckBox("VPN");
    private final JCheckBox diagnosticsTopic = new JCheckBox("Zertifikate, Backups");
    private transient WebSocket socket;
    private transient IPFireEvents.EventListener connectedListener;
    private transient Session session;
    private final Timer retryTimer = new Timer(0, event -> openConnection(session));

    private static final class WrappingEditorKit extends StyledEditorKit {
        private static final long serialVersionUID = 1L;

        @Override
        public ViewFactory getViewFactory() {
            ViewFactory standardViews = super.getViewFactory();
            return element -> {
                if (!AbstractDocument.ContentElementName.equals(element.getName())) {
                    return standardViews.create(element);
                }
                return new LabelView(element) {
                    @Override
                    public float getMinimumSpan(int axis) {
                        return axis == View.X_AXIS ? 0 : super.getMinimumSpan(axis);
                    }
                };
            };
        }
    }

    private static final class Session {
        final String url;
        final String certificatePath;
        volatile boolean cancelled;
        boolean connectedBefore;
        int retrySeconds = 1;

        Session(String url, String certificatePath) {
            this.url = url;
            this.certificatePath = certificatePath;
        }
    }

    static void open() {
        SwingUtilities.invokeLater(() -> {
            JFrame frame = new JFrame("IPFire API v2");
            frame.setDefaultCloseOperation(JFrame.EXIT_ON_CLOSE);
            frame.setContentPane(new IPFireEventsWindow());
            frame.pack();
            frame.setLocationByPlatform(true);
            frame.setVisible(true);
        });
    }

    IPFireEventsWindow() {
        super(new BorderLayout(0, 12));
        setBorder(BorderFactory.createEmptyBorder(16, 16, 16, 16));
        retryTimer.setRepeats(false);

        JPanel form = new JPanel(new GridBagLayout());
        port.setEditor(new JSpinner.NumberEditor(port, "0"));
        addField(form, 0, "Server-Adresse/Hostname", createAddressRow()).setLabelFor(address);
        addField(form, 1, "Zertifikat (optional)", certificate);
        addField(form, 2, "API-Token", token);
        GridBagConstraints browsePosition = new GridBagConstraints();
        browsePosition.gridx = 2;
        browsePosition.gridy = 1;
        form.add(browse, browsePosition);
        browse.addActionListener(event -> selectCertificate());
        GridBagConstraints pastePosition = new GridBagConstraints();
        pastePosition.gridx = 2;
        pastePosition.gridy = 2;
        form.add(pasteToken, pastePosition);
        pasteToken.addActionListener(event -> {
            token.selectAll();
            token.paste();
            token.requestFocusInWindow();
        });
        add(form, BorderLayout.NORTH);

        output.setEditorKit(new WrappingEditorKit());
        output.setEditable(false);
        output.setFont(new Font(Font.MONOSPACED, Font.PLAIN, output.getFont().getSize()));
        var metrics = output.getFontMetrics(output.getFont());
        int timeWidth = metrics.stringWidth("00:00:00" + COLUMN_GAP);
        StyleConstants.setLeftIndent(logParagraph, timeWidth);
        StyleConstants.setLeftIndent(logFirstParagraph, timeWidth);
        StyleConstants.setFirstLineIndent(logFirstParagraph, -timeWidth);
        int outputWidth = metrics.charWidth('0') * 64;
        JScrollPane messages = new JScrollPane(output);
        messages.setPreferredSize(new Dimension(outputWidth, metrics.getHeight() * 16));
        messages.setBorder(BorderFactory.createTitledBorder("API-Nachrichten"));
        JPanel monitor = new JPanel(new BorderLayout(0, 6));
        monitor.add(createTopicSelector(outputWidth), BorderLayout.NORTH);
        monitor.add(messages, BorderLayout.CENTER);
        add(monitor, BorderLayout.CENTER);

        JPanel actions = new JPanel(new BorderLayout(12, 0));
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.TRAILING, 6, 0));
        JButton clear = new JButton("Anzeige leeren");
        clear.addActionListener(event -> {
            output.setText("");
            logEntryLengths.clear();
        });
        buttons.add(clear);
        buttons.add(toggle);
        actions.add(status, BorderLayout.CENTER);
        actions.add(buttons, BorderLayout.EAST);
        add(actions, BorderLayout.SOUTH);
        toggle.addActionListener(event -> {
            if (session == null) {
                connect();
            } else {
                disconnect();
            }
        });
        token.addActionListener(event -> {
            if (session == null && toggle.isEnabled()) {
                connect();
            }
        });
    }

    private JScrollPane createTopicSelector(int outputWidth) {
        JPanel topics = new JPanel(new GridBagLayout());
        topics.setBorder(BorderFactory.createTitledBorder("Ereignisse anzeigen"));
        JCheckBox[] individualTopics = {systemTopic, redTopic, trafficTopic, networkTopic,
            dhcpTopic, servicesTopic, addonsTopic, updatesTopic, diagnosticsTopic, vpnTopic};
        JCheckBox[] options = {allTopics, systemTopic, redTopic, trafficTopic, networkTopic,
            dhcpTopic, servicesTopic, addonsTopic, updatesTopic, diagnosticsTopic, vpnTopic};
        for (int i = 0; i < options.length; i++) {
            GridBagConstraints position = new GridBagConstraints();
            position.gridx = i % 5;
            position.gridy = i / 5;
            position.anchor = GridBagConstraints.LINE_START;
            position.weightx = 1;
            topics.add(options[i], position);
        }
        // The wildcard also includes future events not yet listed in the GUI.
        allTopics.setToolTipText("Alle Ereignisse anzeigen (auch neue, unbekannte Ereignisse)");
        allTopics.addActionListener(event -> {
            if (allTopics.isSelected()) {
                for (JCheckBox option : individualTopics) {
                    option.setSelected(false);
                }
            }
        });
        for (JCheckBox option : individualTopics) {
            option.addActionListener(event -> {
                if (option.isSelected()) {
                    allTopics.setSelected(false);
                }
            });
        }
        systemTopic.setToolTipText("system.info");
        redTopic.setToolTipText("red.status");
        trafficTopic.setToolTipText("network.traffic, network.traffic_volume, red.traffic");
        networkTopic.setToolTipText("network.interfaces, network.dns, network.hosts, network.vlans, network.neighbors, network.routes, network.conntrack, network.gateway_latency");
        dhcpTopic.setToolTipText("dhcp.leases");
        servicesTopic.setToolTipText("services.status");
        addonsTopic.setToolTipText("addons.status");
        updatesTopic.setToolTipText("updates.status");
        vpnTopic.setToolTipText("vpn.openvpn");
        diagnosticsTopic.setToolTipText("certificates.status, backups.list");

        JScrollPane scroller = new JScrollPane(
            topics, JScrollPane.VERTICAL_SCROLLBAR_NEVER, JScrollPane.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        scroller.setBorder(BorderFactory.createEmptyBorder());
        int height = topics.getPreferredSize().height + scroller.getHorizontalScrollBar().getPreferredSize().height;
        scroller.setPreferredSize(new Dimension(outputWidth, height));
        return scroller;
    }

    private JPanel createAddressRow() {
        JPanel row = new JPanel(new GridBagLayout());
        protocol.getAccessibleContext().setAccessibleName("Protokoll");
        port.getAccessibleContext().setAccessibleName("Port");
        GridBagConstraints position = new GridBagConstraints();
        position.gridy = 0;
        position.insets = new Insets(0, 0, 0, 4);
        row.add(protocol, position);
        row.add(new JLabel("://"), position);
        position.weightx = 1;
        position.fill = GridBagConstraints.HORIZONTAL;
        row.add(address, position);
        position.weightx = 0;
        position.fill = GridBagConstraints.NONE;
        row.add(new JLabel(":"), position);
        position.insets = new Insets(0, 0, 0, 0);
        row.add(port, position);
        return row;
    }

    private static JLabel addField(JPanel form, int row, String name, JComponent input) {
        GridBagConstraints position = new GridBagConstraints();
        position.gridx = 0;
        position.gridy = row;
        position.anchor = GridBagConstraints.LINE_START;
        position.insets = new Insets(4, 0, 4, 10);
        JLabel label = new JLabel(name);
        label.setLabelFor(input);
        form.add(label, position);
        position.gridx = 1;
        position.weightx = 1;
        position.fill = GridBagConstraints.HORIZONTAL;
        form.add(input, position);
        return label;
    }

    private void selectCertificate() {
        JFileChooser chooser = certificateChooser();
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            certificate.setText(chooser.getSelectedFile().getAbsolutePath());
        }
    }

    static JFileChooser certificateChooser() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Öffentliche Zertifikatsdatei auswählen");
        chooser.setFileFilter(new FileNameExtensionFilter("PEM-Zertifikate (*.pem)", "pem"));
        return chooser;
    }

    private void connect() {
        URI endpoint;
        try {
            port.commitEdit();
            endpoint = connectionUri((String) protocol.getSelectedItem(), address.getText().trim(), (int) port.getValue());
        } catch (ParseException error) {
            status.setText("Der Port muss zwischen 1 und 65535 liegen.");
            return;
        } catch (URISyntaxException error) {
            status.setText("Host, IP-Adresse oder vollständige wss-Adresse prüfen.");
            return;
        }
        address.setText(endpoint.getHost() + requestTarget(endpoint));
        port.setValue(endpoint.getPort());
        session = new Session(endpoint.toString(), certificate.getText().trim());
        setFieldsEnabled(false);
        toggle.setText("Trennen");
        openConnection(session);
    }

    static URI connectionUri(String protocol, String address, int port) throws URISyntaxException {
        boolean fullUrl = address.matches("(?i)[a-z][a-z0-9+.-]*://.*");
        if (!fullUrl && address.matches("[0-9a-fA-F:.]*:[0-9a-fA-F:.]*:[0-9a-fA-F:.]*")) {
            address = "[" + address + "]";
        }
        URI entered = new URI(fullUrl ? address : protocol + "://" + address);
        if (!protocol.equalsIgnoreCase(entered.getScheme()) || entered.getHost() == null
                || entered.getRawUserInfo() != null || entered.getRawFragment() != null) {
            throw new URISyntaxException(address, "Invalid WebSocket address");
        }
        int selectedPort = entered.getPort();
        if (selectedPort == -1) {
            selectedPort = fullUrl ? 443 : port;
        }
        if (selectedPort < 1 || selectedPort > 65535) {
            throw new URISyntaxException(address, "Invalid port");
        }
        return new URI(protocol + "://" + entered.getHost() + ":" + selectedPort + requestTarget(entered));
    }

    private static String requestTarget(URI endpoint) {
        String query = endpoint.getRawQuery();
        return endpoint.getRawPath() + (query == null ? "" : "?" + query);
    }

    boolean showsMessage(String message) {
        if (allTopics.isSelected()) {
            return true;
        }
        String event = eventName(message);
        return event == null || (systemTopic.isSelected() && event.equals("system.info"))
            || (redTopic.isSelected() && event.equals("red.status"))
            || (trafficTopic.isSelected() && (event.equals("network.traffic") || event.equals("network.traffic_volume") || event.equals("red.traffic")))
            || (networkTopic.isSelected() && (event.equals("network.interfaces")
                || event.equals("network.dns") || event.equals("network.hosts") || event.equals("network.vlans")
                || event.equals("network.neighbors") || event.equals("network.routes")
                || event.equals("network.conntrack") || event.equals("network.gateway_latency")))
            || (dhcpTopic.isSelected() && event.equals("dhcp.leases"))
            || (vpnTopic.isSelected() && event.equals("vpn.openvpn"))
            || (servicesTopic.isSelected() && event.equals("services.status"))
            || (addonsTopic.isSelected() && event.equals("addons.status"))
            || (updatesTopic.isSelected() && event.equals("updates.status"))
            || (diagnosticsTopic.isSelected() && (event.equals("certificates.status")
                || event.equals("backups.list")));
    }

    static String eventName(String message) {
        var tokens = JSON_TOKEN.matcher(message);
        int depth = 0;
        while (tokens.find()) {
            String token = tokens.group();
            if (token.equals("{") || token.equals("[")) {
                ++depth;
            } else if (token.equals("}") || token.equals("]")) {
                --depth;
            } else if (depth == 1 && token.equals("\"event\"")
                    && tokens.find() && tokens.group().equals(":")) {
                if (tokens.find() && tokens.group().startsWith("\"")) {
                    String name = tokens.group();
                    return name.substring(1, name.length() - 1);
                }
                return null;
            }
        }
        return null;
    }

    private void openConnection(Session current) {
        if (current == null || current.cancelled) {
            return;
        }
        char[] password = token.getPassword();
        Consumer<String> display = message -> {
            LocalTime receivedAt = LocalTime.now();
            SwingUtilities.invokeLater(() -> {
                if (session == current && showsMessage(message)) {
                    append(receivedAt, message);
                }
            });
        };
        IPFireEvents.EventListener listener = new IPFireEvents.EventListener(
            display, () -> display.accept("----- Verbunden -----"));
        status.setText("Verbindung wird aufgebaut …");

        new SwingWorker<WebSocket, Void>() {
            @Override
            protected WebSocket doInBackground() throws Exception {
                WebSocket connected;
                try {
                    connected = IPFireEvents.connect(
                        current.url, current.certificatePath, new String(password), listener);
                } finally {
                    Arrays.fill(password, '\0');
                }
                try {
                    if (current.cancelled) {
                        connected.abort();
                    } else {
                        IPFireEvents.subscribeAll(connected);
                    }
                    return connected;
                } catch (Exception error) {
                    connected.abort();
                    throw error;
                }
            }

            @Override
            protected void done() {
                WebSocket connected;
                try {
                    connected = get();
                } catch (InterruptedException error) {
                    Thread.currentThread().interrupt();
                    if (session == current) {
                        showDisconnected("Getrennt");
                    }
                    return;
                } catch (ExecutionException error) {
                    if (session == current) {
                        if (current.connectedBefore && canRetry(error)) {
                            scheduleRetry(current);
                        } else {
                            showDisconnected(connectionError(error));
                        }
                    }
                    return;
                }
                if (session != current) {
                    connected.abort();
                    return;
                }
                socket = connected;
                connectedListener = listener;
                current.connectedBefore = true;
                current.retrySeconds = 1;
                status.setText("Verbunden");
                listener.closed.whenComplete((ignored, error) -> SwingUtilities.invokeLater(() -> {
                    if (session == current && socket == connected) {
                        socket = null;
                        connectedListener = null;
                        scheduleRetry(current);
                    }
                }));
            }
        }.execute();
    }

    private void scheduleRetry(Session current) {
        int seconds = current.retrySeconds;
        status.setText("Verbindung unterbrochen. Neuer Versuch in " + seconds + " s …");
        retryTimer.setInitialDelay(seconds * 1000);
        retryTimer.restart();
        current.retrySeconds = Math.min(seconds * 2, 30);
    }

    private void disconnect() {
        WebSocket closing = socket;
        IPFireEvents.EventListener listener = connectedListener;
        session.cancelled = true;
        session = null;
        retryTimer.stop();
        if (closing == null) {
            showDisconnected("Getrennt");
            return;
        }
        toggle.setEnabled(false);
        status.setText("Verbindung wird getrennt …");
        CompletableFuture.runAsync(() -> IPFireEvents.close(closing, listener))
            .whenComplete((ignored, error) -> SwingUtilities.invokeLater(() -> showDisconnected("Getrennt")));
    }

    private void showDisconnected(String message) {
        session = null;
        retryTimer.stop();
        socket = null;
        connectedListener = null;
        setFieldsEnabled(true);
        toggle.setText("Verbinden");
        toggle.setEnabled(true);
        status.setText(message);
    }

    private static boolean canRetry(Throwable error) {
        boolean transientFailure = false;
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof SSLException || cause instanceof java.nio.file.FileSystemException) {
                return false;
            }
            if (cause instanceof WebSocketHandshakeException) {
                int code = ((WebSocketHandshakeException) cause).getResponse().statusCode();
                return code == 429 || code >= 500;
            }
            if (cause instanceof IOException || cause instanceof TimeoutException) {
                transientFailure = true;
            }
        }
        return transientFailure;
    }

    private void setFieldsEnabled(boolean enabled) {
        address.setEnabled(enabled);
        port.setEnabled(enabled);
        protocol.setEnabled(enabled);
        certificate.setEnabled(enabled);
        token.setEnabled(enabled);
        browse.setEnabled(enabled);
        pasteToken.setEnabled(enabled);
    }

    private void append(LocalTime receivedAt, String message) {
        var document = output.getStyledDocument();
        String entry = LOG_TIME.format(receivedAt) + COLUMN_GAP + message;
        try {
            int start = document.getLength();
            document.insertString(start, entry + "\n", null);
            document.setParagraphAttributes(start, entry.length(), logParagraph, true);
            document.setParagraphAttributes(start, 0, logFirstParagraph, true);
            logEntryLengths.addLast(entry.length() + 1);
            int trim = 0;
            while (document.getLength() - trim > OUTPUT_LIMIT && logEntryLengths.size() > 1) {
                trim += logEntryLengths.removeFirst();
            }
            if (trim > 0) {
                document.remove(0, trim);
            }
            output.setCaretPosition(document.getLength());
        } catch (BadLocationException error) {
            throw new IllegalStateException("Could not append API message", error);
        }
    }

    private static String connectionError(Throwable error) {
        for (Throwable cause = error; cause != null; cause = cause.getCause()) {
            if (cause instanceof SSLException) {
                return "TLS-Prüfung fehlgeschlagen. Hostnamen und Zertifikat prüfen.";
            }
            if (cause instanceof WebSocketHandshakeException) {
                int code = ((WebSocketHandshakeException) cause).getResponse().statusCode();
                return code == 401 ? "API-Token wurde abgelehnt." : "WebSocket-Anfrage abgelehnt (HTTP " + code + ").";
            }
            if (cause instanceof IPFireEvents.InvalidTokenException) {
                return "API-Token unvollständig oder ungültig. Vollständigen Token einfügen.";
            }
            if (cause instanceof URISyntaxException) {
                return "Ungültige WebSocket-URL. Erwartet wird wss://Hostname:8444/.";
            }
            if (cause instanceof java.nio.file.InvalidPathException
                    || cause instanceof java.nio.file.FileSystemException
                    || cause instanceof java.security.cert.CertificateException) {
                return "Zertifikatsdatei konnte nicht gelesen werden.";
            }
        }
        return "Verbindung fehlgeschlagen. Adresse und API-Dienst prüfen.";
    }
}
