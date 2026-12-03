package com.passhouse.ui;

import com.passhouse.crypto.VaultCryptoException;
import com.passhouse.model.VaultData;
import com.passhouse.storage.VaultSessionStore;
import com.passhouse.storage.VaultStorage;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.control.*;
import javafx.scene.layout.*;
import javafx.stage.FileChooser;
import javafx.stage.Window;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.function.Consumer;

public final class UnlockView extends StackPane {

    private final VaultStorage storage;
    private final I18n i18n;
    private final ThemeManager themeManager;
    private final UnlockHandler onUnlocked;
    private final Consumer<Path> onSelectRememberedVault;
    private final Consumer<Path> onCloseRememberedVault;
    private final Runnable onOpenGenerator;
    private final Runnable i18nListener;
    private final Label titleLabel = new Label();
    private final Label hintLabel = new Label();
    private final Label openVaultsLabel = new Label();
    private final FlowPane openVaultsFlow = new FlowPane(8, 8);
    private final VBox openVaultsBox = new VBox(6);
    private final Label vaultPathTitleLabel = new Label();
    private final FlowPane vaultPathFlow = new FlowPane(0, 2);
    private final Tooltip vaultPathTooltip = new Tooltip();
    private final Button openPathButton = new Button();
    private final Button newPathButton = new Button();
    private final Button settingsButton = new Button();
    private final Label passwordLabel = new Label();
    private final PasswordField passwordField = new PasswordField();
    private final Label confirmLabel = new Label();
    private final PasswordField confirmField = new PasswordField();
    private final VBox confirmBox = new VBox(6);
    private final Label errorLabel = new Label();
    private final Button submitButton = new Button();
    private final Button generatorModeButton = new Button();
    private final ProgressIndicator spinner = new ProgressIndicator();
    private final Label workingLabel = new Label();
    private final HBox workingBox = new HBox(8);
    private Path vaultPath;
    private List<VaultSessionStore.OpenVault> openVaults;

    public UnlockView(
            VaultStorage storage,
            I18n i18n,
            ThemeManager themeManager,
            Path initialVaultPath,
            List<VaultSessionStore.OpenVault> openVaults,
            String initialError,
            UnlockHandler onUnlocked,
            Consumer<Path> onSelectRememberedVault,
            Consumer<Path> onCloseRememberedVault
    ) {
        this(
                storage,
                i18n,
                themeManager,
                initialVaultPath,
                openVaults,
                initialError,
                onUnlocked,
                onSelectRememberedVault,
                onCloseRememberedVault,
                null
        );
    }

    public UnlockView(
            VaultStorage storage,
            I18n i18n,
            ThemeManager themeManager,
            Path initialVaultPath,
            List<VaultSessionStore.OpenVault> openVaults,
            String initialError,
            UnlockHandler onUnlocked,
            Consumer<Path> onSelectRememberedVault,
            Consumer<Path> onCloseRememberedVault,
            Runnable onOpenGenerator
    ) {
        this.storage = storage;
        this.i18n = i18n;
        this.themeManager = themeManager;
        this.vaultPath = initialVaultPath.toAbsolutePath().normalize();
        this.openVaults = List.copyOf(openVaults);
        this.onUnlocked = onUnlocked;
        this.onSelectRememberedVault = onSelectRememberedVault;
        this.onCloseRememberedVault = onCloseRememberedVault;
        this.onOpenGenerator = onOpenGenerator;

        getStyleClass().add("auth-container");
        setPadding(new Insets(24));

        VBox card = buildCard();
        getChildren().add(card);

        this.i18nListener = this::refreshTexts;
        i18n.addListener(i18nListener);

        updateVaultMode();
        if (initialError != null && !initialError.isBlank()) {
            showError(initialError);
        }
    }

    private static Path findExistingDirectory(Path candidate) {
        Path current = candidate;
        while (current != null && !Files.isDirectory(current)) {
            current = current.getParent();
        }
        if (current != null) {
            return current;
        }
        Path home = Path.of(System.getProperty("user.home"));
        return Files.isDirectory(home) ? home : null;
    }

    private static List<String> splitPathSegments(String rawPath) {
        List<String> segments = new ArrayList<>();
        int start = 0;
        int len = rawPath.length();
        for (int i = 0; i < len; i++) {
            char ch = rawPath.charAt(i);
            if (ch == '\\' || ch == '/') {
                if (i == start && i + 1 < len && (rawPath.charAt(i + 1) == '\\' || rawPath.charAt(i + 1) == '/')) {
                    continue;
                }
                segments.add(rawPath.substring(start, i + 1));
                start = i + 1;
            }
        }
        if (start < len) {
            segments.add(rawPath.substring(start));
        }
        return segments;
    }

    public void dispose() {
        i18n.removeListener(i18nListener);
    }

    public void focusPassword() {
        passwordField.requestFocus();
    }

    public Path currentVaultPath() {
        return vaultPath;
    }

    public void updateOpenVaults(List<VaultSessionStore.OpenVault> updated) {
        this.openVaults = List.copyOf(updated);
        rebuildOpenVaults();
    }

    private VBox buildCard() {
        titleLabel.getStyleClass().add("app-title");
        hintLabel.getStyleClass().add("section-subtitle");
        hintLabel.setWrapText(true);

        settingsButton.setGraphic(SvgIcons.createUi("cog", 15));
        settingsButton.getStyleClass().addAll("icon-only-button", "settings-button");
        settingsButton.setOnAction(e -> SettingsDialog.show(
                getScene() != null ? getScene().getWindow() : null,
                i18n,
                themeManager
        ));

        Region headerSpacer = new Region();
        HBox.setHgrow(headerSpacer, Priority.ALWAYS);
        HBox headerRow = new HBox(8, titleLabel, headerSpacer, settingsButton);
        headerRow.setAlignment(Pos.CENTER_LEFT);

        openVaultsLabel.getStyleClass().add("section-label");
        openVaultsBox.getChildren().addAll(openVaultsLabel, openVaultsFlow);

        vaultPathTitleLabel.getStyleClass().add("section-label");
        vaultPathFlow.setMinWidth(0);
        vaultPathFlow.setPrefWrapLength(280);
        vaultPathFlow.setMaxWidth(Double.MAX_VALUE);
        HBox.setHgrow(vaultPathFlow, Priority.ALWAYS);
        Tooltip.install(vaultPathFlow, vaultPathTooltip);

        openPathButton.getStyleClass().add("secondary-button");
        openPathButton.setMinWidth(Region.USE_PREF_SIZE);
        openPathButton.setOnAction(e -> chooseExistingVaultFile());

        newPathButton.getStyleClass().add("secondary-button");
        newPathButton.setMinWidth(Region.USE_PREF_SIZE);
        newPathButton.setOnAction(e -> chooseNewVaultFile());

        HBox pathButtons = new HBox(6, openPathButton, newPathButton);
        pathButtons.setAlignment(Pos.CENTER_RIGHT);

        HBox pathRow = new HBox(10, vaultPathFlow, pathButtons);
        pathRow.setAlignment(Pos.CENTER_LEFT);

        passwordLabel.getStyleClass().add("section-label");
        confirmLabel.getStyleClass().add("section-label");

        passwordField.setOnAction(e -> {
            if (confirmBox.isVisible()) {
                confirmField.requestFocus();
            } else {
                submit();
            }
        });
        confirmField.setOnAction(e -> submit());

        confirmBox.getChildren().addAll(confirmLabel, confirmField);

        errorLabel.getStyleClass().add("error-label");
        errorLabel.setWrapText(true);
        errorLabel.setVisible(false);
        errorLabel.setManaged(false);

        submitButton.getStyleClass().add("primary-button");
        submitButton.setMaxWidth(Double.MAX_VALUE);
        submitButton.setMinHeight(40);
        submitButton.setOnAction(e -> submit());

        generatorModeButton.setGraphic(SvgIcons.createUi("bolt", 14));
        generatorModeButton.setGraphicTextGap(7);
        generatorModeButton.getStyleClass().addAll("secondary-button", "unlock-generator-btn");
        generatorModeButton.setMaxWidth(Double.MAX_VALUE);
        generatorModeButton.setMinHeight(36);
        boolean hasGenerator = onOpenGenerator != null;
        generatorModeButton.setVisible(hasGenerator);
        generatorModeButton.setManaged(hasGenerator);
        generatorModeButton.setOnAction(e -> {
            if (onOpenGenerator != null) {
                onOpenGenerator.run();
            }
        });

        spinner.setPrefSize(18, 18);
        workingLabel.getStyleClass().add("muted-label");
        workingBox.setAlignment(Pos.CENTER);
        workingBox.getChildren().addAll(spinner, workingLabel);
        workingBox.setVisible(false);
        workingBox.setManaged(false);

        VBox card = new VBox(14,
                headerRow,
                hintLabel,
                openVaultsBox,
                new VBox(5, vaultPathTitleLabel, pathRow),
                new VBox(6, passwordLabel, passwordField),
                confirmBox,
                errorLabel,
                submitButton,
                generatorModeButton,
                workingBox
        );
        card.getStyleClass().add("auth-card");
        card.setMaxWidth(540);
        card.setPrefWidth(500);
        card.setMaxHeight(Region.USE_PREF_SIZE);
        return card;
    }

    private void refreshTexts() {
        boolean exists = Files.exists(vaultPath);
        titleLabel.setText(i18n.get(exists ? "auth.unlock.title" : "auth.create.title"));
        hintLabel.setText(i18n.get(exists ? "auth.unlock.hint" : "auth.create.hint"));
        String settingsTip = i18n.get("settings.button.tooltip");
        settingsButton.setTooltip(new Tooltip(settingsTip));
        settingsButton.setAccessibleText(settingsTip);
        openVaultsLabel.setText(i18n.get("vaults.remembered.label"));
        vaultPathTitleLabel.setText(i18n.get("auth.vault.path"));
        String rawPath = vaultPath.toAbsolutePath().toString();
        renderVaultPath(rawPath);
        vaultPathTooltip.setText(rawPath);
        openPathButton.setText(i18n.get("auth.vault.choose"));
        newPathButton.setText(i18n.get("auth.vault.new"));
        passwordLabel.setText(i18n.get("auth.password.label"));
        passwordField.setPromptText(i18n.get("auth.password.placeholder"));
        confirmLabel.setText(i18n.get("auth.confirm.label"));
        confirmField.setPromptText(i18n.get("auth.confirm.placeholder"));
        submitButton.setText(i18n.get(exists ? "auth.button.unlock" : "auth.button.create"));
        generatorModeButton.setText(i18n.get("generator.nav.open"));
        workingLabel.setText(i18n.get("auth.working"));
        rebuildOpenVaults();
    }

    private void rebuildOpenVaults() {
        boolean hasVaults = !openVaults.isEmpty();
        openVaultsBox.setVisible(hasVaults);
        openVaultsBox.setManaged(hasVaults);
        openVaultsFlow.getChildren().clear();
        if (!hasVaults) {
            return;
        }
        for (VaultSessionStore.OpenVault entry : openVaults) {
            String displayName = VaultSessionStore.formatDisplayName(entry, openVaults);

            Button selectBtn = new Button(displayName);
            selectBtn.setGraphic(SvgIcons.createUi(entry.unlocked() ? "database" : "lock-closed", 13));
            selectBtn.setGraphicTextGap(6);
            selectBtn.getStyleClass().add("vault-pill-label");
            selectBtn.setTooltip(new Tooltip(
                    entry.path() + "\n" + i18n.get(entry.unlocked() ? "vaults.state.unlocked" : "vaults.state.locked")
            ));
            selectBtn.setOnAction(e -> {
                if (entry.unlocked()) {
                    onSelectRememberedVault.accept(entry.path());
                } else {
                    vaultPath = entry.path();
                    updateVaultMode();
                    passwordField.requestFocus();
                }
            });

            Button closeBtn = new Button();
            closeBtn.setGraphic(SvgIcons.createUi("x-mark", 11));
            closeBtn.getStyleClass().add("vault-pill-close");
            String closeTip = i18n.get("vaults.close.tooltip");
            closeBtn.setTooltip(new Tooltip(closeTip));
            closeBtn.setAccessibleText(closeTip);
            closeBtn.setOnAction(e -> onCloseRememberedVault.accept(entry.path()));

            HBox pill = new HBox(2, selectBtn, closeBtn);
            pill.setAlignment(Pos.CENTER_LEFT);
            pill.getStyleClass().add("vault-pill");
            if (entry.path().equals(vaultPath)) {
                pill.getStyleClass().add("vault-pill-active");
            }
            openVaultsFlow.getChildren().add(pill);
        }
    }

    private void updateVaultMode() {
        boolean exists = Files.exists(vaultPath);
        confirmBox.setVisible(!exists);
        confirmBox.setManaged(!exists);
        confirmField.clear();
        clearError();
        refreshTexts();
    }

    private void chooseExistingVaultFile() {
        FileChooser chooser = createVaultChooser();
        Window window = getScene() != null ? getScene().getWindow() : null;
        File selected = chooser.showOpenDialog(window);
        if (selected != null) {
            Path chosenPath = selected.toPath().toAbsolutePath().normalize();
            boolean alreadyUnlocked = openVaults.stream()
                    .anyMatch(v -> v.path().equals(chosenPath) && v.unlocked());
            if (alreadyUnlocked) {
                onSelectRememberedVault.accept(chosenPath);
                return;
            }
            vaultPath = chosenPath;
            updateVaultMode();
            passwordField.requestFocus();
        }
    }

    private void chooseNewVaultFile() {
        FileChooser chooser = createVaultChooser();
        chooser.setInitialFileName("vault.phdb");
        Window window = getScene() != null ? getScene().getWindow() : null;
        File selected = chooser.showSaveDialog(window);
        if (selected != null) {
            Path chosenPath = selected.toPath().toAbsolutePath().normalize();
            if (!Files.exists(chosenPath) && !chosenPath.getFileName().toString().toLowerCase(Locale.ROOT).endsWith(".phdb")) {
                chosenPath = chosenPath.resolveSibling(chosenPath.getFileName() + ".phdb");
            }
            vaultPath = chosenPath;
            updateVaultMode();
            passwordField.requestFocus();
        }
    }

    private FileChooser createVaultChooser() {
        FileChooser chooser = new FileChooser();
        chooser.setTitle(i18n.get("auth.vault.chooser.title"));
        chooser.getExtensionFilters().add(new FileChooser.ExtensionFilter(i18n.get("auth.vault.filter"), "*.phdb"));
        Path initialDir = findExistingDirectory(vaultPath.toAbsolutePath().getParent());
        if (initialDir != null) {
            chooser.setInitialDirectory(initialDir.toFile());
        }
        return chooser;
    }

    private void renderVaultPath(String rawPath) {
        vaultPathFlow.getChildren().clear();
        for (String segment : splitPathSegments(rawPath)) {
            Label segLabel = new Label(segment);
            segLabel.getStyleClass().add("mono-text");
            segLabel.setMinWidth(Region.USE_PREF_SIZE);
            vaultPathFlow.getChildren().add(segLabel);
        }
    }

    private void submit() {
        clearError();
        String passText = passwordField.getText();
        if (passText == null || passText.isEmpty()) {
            showError(i18n.get("auth.error.empty"));
            return;
        }
        boolean creating = !Files.exists(vaultPath);
        if (creating && !passText.equals(confirmField.getText())) {
            showError(i18n.get("auth.error.mismatch"));
            return;
        }

        char[] masterPassword = passText.toCharArray();
        setBusy(true);

        Task<UnlockOutcome> task = new Task<>() {
            @Override
            protected UnlockOutcome call() throws Exception {
                if (creating) {
                    VaultData created = VaultData.createDefault();
                    String algId = storage.cipherRegistry().defaultCipher().algorithmId();
                    storage.save(vaultPath, created, masterPassword, algId);
                    return new UnlockOutcome(created, algId, true, 0);
                }
                VaultStorage.LoadedVault loaded = storage.load(vaultPath, masterPassword);
                return new UnlockOutcome(loaded.vault(), loaded.algorithmId(), false, loaded.removedDuplicates());
            }
        };

        task.setOnSucceeded(ev -> {
            setBusy(false);
            passwordField.clear();
            confirmField.clear();
            UnlockOutcome outcome = task.getValue();
            onUnlocked.onUnlocked(
                    vaultPath,
                    outcome.vault(),
                    masterPassword,
                    outcome.algorithmId(),
                    outcome.createdNew(),
                    outcome.removedDuplicates()
            );
        });

        task.setOnFailed(ev -> {
            Arrays.fill(masterPassword, '\0');
            setBusy(false);
            Throwable cause = task.getException();
            if (cause instanceof VaultCryptoException cryptoEx) {
                switch (cryptoEx.reason()) {
                    case INVALID_PASSWORD_OR_CORRUPTED -> showError(i18n.get("auth.error.invalid"));
                    case UNSUPPORTED_ALGORITHM -> showError(i18n.get("auth.error.unsupported", cryptoEx.getMessage()));
                    case CRYPTO_ERROR -> showError(i18n.get("auth.error.io", cryptoEx.getMessage()));
                }
            } else {
                String msg = cause != null ? cause.getMessage() : "Unknown error";
                showError(i18n.get("auth.error.io", msg));
            }
            passwordField.selectAll();
            passwordField.requestFocus();
        });

        Thread worker = new Thread(task, "vault-auth-worker");
        worker.setDaemon(true);
        worker.start();
    }

    private void setBusy(boolean busy) {
        passwordField.setDisable(busy);
        confirmField.setDisable(busy);
        openPathButton.setDisable(busy);
        newPathButton.setDisable(busy);
        openVaultsFlow.setDisable(busy);
        submitButton.setDisable(busy);
        generatorModeButton.setDisable(busy);
        workingBox.setVisible(busy);
        workingBox.setManaged(busy);
    }

    private void showError(String message) {
        errorLabel.setText(message);
        errorLabel.setVisible(true);
        errorLabel.setManaged(true);
    }

    private void clearError() {
        errorLabel.setText("");
        errorLabel.setVisible(false);
        errorLabel.setManaged(false);
    }

    @FunctionalInterface
    public interface UnlockHandler {
        void onUnlocked(Path vaultPath, VaultData vault, char[] masterPassword, String algorithmId, boolean createdNew, int removedDuplicates);
    }

    private record UnlockOutcome(VaultData vault, String algorithmId, boolean createdNew, int removedDuplicates) {
    }
}
