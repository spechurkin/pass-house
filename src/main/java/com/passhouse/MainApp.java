package com.passhouse;

import com.passhouse.audit.PasswordAuditService;
import com.passhouse.crypto.CipherRegistry;
import com.passhouse.crypto.VaultCryptoException;
import com.passhouse.model.PasswordGroup;
import com.passhouse.model.VaultData;
import com.passhouse.storage.GroupIconStore;
import com.passhouse.storage.VaultSessionStore;
import com.passhouse.storage.VaultStorage;
import com.passhouse.ui.*;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.concurrent.Task;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Label;
import javafx.scene.control.ProgressIndicator;
import javafx.scene.layout.StackPane;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Consumer;

public final class MainApp extends Application {

    private final VaultStorage storage = new VaultStorage(CipherRegistry.createDefault());
    private final VaultSessionStore sessionStore = VaultSessionStore.createDefault();
    private final GroupIconStore iconStore = GroupIconStore.createDefault();
    private final PasswordAuditService auditService = new PasswordAuditService();
    private final ThemeManager themeManager = new ThemeManager();
    private final I18n i18n = new I18n(ThemeManager.defaultPrefsPath());
    private final ExecutorService previewExecutor = Executors.newFixedThreadPool(2, r -> {
        Thread t = new Thread(r, "vault-sidebar-preview-worker");
        t.setDaemon(true);
        return t;
    });

    private Stage primaryStage;
    private Path currentVaultPath = VaultStorage.defaultVaultPath();
    private UnlockView unlockView;
    private VaultView vaultView;
    private PasswordGeneratorView generatorView;
    private long navigationGeneration;

    static void main(String[] args) {
        launch(args);
    }

    @Override
    public void start(Stage stage) {
        this.primaryStage = stage;
        stage.setMinWidth(680);
        stage.setMinHeight(540);
        AppIcons.applyTo(stage);
        i18n.addListener(() -> stage.setTitle(i18n.get("app.title")));
        stage.setTitle(i18n.get("app.title"));
        themeManager.addListener(() -> {
            Scene scene = primaryStage.getScene();
            if (scene != null && scene.getRoot() != null) {
                themeManager.applyTo(scene.getRoot());
            }
        });

        Optional<Path> rememberedActive = sessionStore.activeVaultPath();
        if (rememberedActive.isPresent()) {
            Path target = rememberedActive.get();
            currentVaultPath = target;
            if (sessionStore.isUnlocked(target)) {
                autoUnlockVault(target, null);
            } else {
                showUnlockView(target, null);
            }
        } else {
            showUnlockView(currentVaultPath, null);
        }
        stage.show();
    }

    @Override
    public void stop() {
        navigationGeneration++;
        closeActiveViews();
        previewExecutor.shutdownNow();
    }

    private void closeActiveViews() {
        if (generatorView != null) {
            generatorView.dispose();
            generatorView = null;
        }
        if (vaultView != null) {
            vaultView.flushAndClose();
            vaultView = null;
        }
        if (unlockView != null) {
            unlockView.dispose();
            unlockView = null;
        }
    }

    private void showGeneratorView(Consumer<String> onUsePassword) {
        if (generatorView != null) {
            generatorView.dispose();
            generatorView = null;
        }
        boolean hasUnlockedVault = vaultView != null;
        Consumer<String> applyCallback = onUsePassword == null ? null : password -> {
            returnFromGenerator();
            onUsePassword.accept(password);
        };
        generatorView = new PasswordGeneratorView(
                i18n,
                themeManager,
                auditService,
                hasUnlockedVault,
                this::returnFromGenerator,
                applyCallback
        );
        applyRoot(generatorView);
    }

    private void returnFromGenerator() {
        if (generatorView != null) {
            generatorView.dispose();
            generatorView = null;
        }
        if (vaultView != null) {
            applyRoot(vaultView);
        } else if (unlockView != null) {
            applyRoot(unlockView);
            Platform.runLater(unlockView::focusPassword);
        } else {
            showUnlockView(currentVaultPath, null);
        }
    }

    private void autoUnlockVault(Path targetPath, String targetGroupId) {
        Path normalized = targetPath.toAbsolutePath().normalize();
        navigationGeneration++;
        long gen = navigationGeneration;
        closeActiveViews();
        currentVaultPath = normalized;

        if (!Files.isRegularFile(normalized)) {
            sessionStore.clearCorruptedSecret(normalized);
            showUnlockView(normalized, i18n.get("auth.error.missing", normalized.toString()));
            return;
        }

        applyRoot(buildLoadingView(normalized));

        Task<AutoUnlockResult> task = new Task<>() {
            @Override
            protected AutoUnlockResult call() throws Exception {
                Optional<char[]> restored = sessionStore.restorePassword(normalized);
                if (restored.isEmpty()) {
                    throw new IllegalStateException("Saved session credential unavailable");
                }
                char[] password = restored.get();
                try {
                    VaultStorage.LoadedVault loaded = storage.load(normalized, password);
                    return new AutoUnlockResult(loaded.vault(), password, loaded.algorithmId(), loaded.removedDuplicates());
                } catch (Exception e) {
                    Arrays.fill(password, '\0');
                    throw e;
                }
            }
        };

        task.setOnSucceeded(ev -> {
            AutoUnlockResult result = task.getValue();
            if (gen != navigationGeneration) {
                Arrays.fill(result.password(), '\0');
                return;
            }
            sessionStore.setActiveVault(normalized);
            String status = result.removedDuplicates() > 0
                    ? i18n.get("status.unlocked.dedup", result.vault().entries().size(), result.removedDuplicates())
                    : i18n.get("status.unlocked", result.vault().entries().size());
            showVaultView(normalized, result.vault(), result.password(), result.algorithmId(), targetGroupId, status);
        });

        task.setOnFailed(ev -> {
            if (gen != navigationGeneration) {
                return;
            }
            sessionStore.clearCorruptedSecret(normalized);
            Throwable cause = task.getException();
            String errorMsg;
            if (cause instanceof VaultCryptoException cryptoEx && cryptoEx.reason() == VaultCryptoException.Reason.UNSUPPORTED_ALGORITHM) {
                errorMsg = i18n.get("auth.error.unsupported", cryptoEx.getMessage());
            } else {
                errorMsg = i18n.get("auth.error.session_expired");
            }
            showUnlockView(normalized, errorMsg);
        });

        Thread worker = new Thread(task, "vault-auto-unlock-worker");
        worker.setDaemon(true);
        worker.start();
    }

    private Parent buildLoadingView(Path targetPath) {
        ProgressIndicator spinner = new ProgressIndicator();
        spinner.setPrefSize(32, 32);

        Label title = new Label(i18n.get("auth.auto_unlocking"));
        title.getStyleClass().add("app-title");

        Path fileName = targetPath.getFileName();
        Label pathLabel = new Label(fileName != null ? fileName.toString() : targetPath.toString());
        pathLabel.getStyleClass().add("muted-label");

        VBox card = new VBox(12, spinner, title, pathLabel);
        card.setAlignment(Pos.CENTER);
        card.getStyleClass().add("auth-card");
        card.setMaxWidth(420);
        card.setMaxHeight(javafx.scene.layout.Region.USE_PREF_SIZE);

        StackPane root = new StackPane(card);
        root.getStyleClass().add("auth-container");
        root.setPadding(new Insets(24));
        return root;
    }

    private void showUnlockView(Path vaultPath, String initialError) {
        navigationGeneration++;
        closeActiveViews();
        currentVaultPath = vaultPath.toAbsolutePath().normalize();

        unlockView = new UnlockView(
                storage,
                i18n,
                themeManager,
                currentVaultPath,
                sessionStore.openVaults(),
                initialError,
                (path, vault, password, algId, createdNew, removedDupes) -> {
                    Path normalized = path.toAbsolutePath().normalize();
                    currentVaultPath = normalized;
                    sessionStore.rememberUnlocked(normalized, password);
                    String status;
                    if (createdNew) {
                        status = i18n.get("status.created");
                    } else if (removedDupes > 0) {
                        status = i18n.get("status.unlocked.dedup", vault.entries().size(), removedDupes);
                    } else {
                        status = i18n.get("status.unlocked", vault.entries().size());
                    }
                    showVaultView(normalized, vault, password, algId, null, status);
                },
                path -> selectVault(path, null),
                this::closeVault,
                () -> showGeneratorView(null)
        );
        applyRoot(unlockView);
        Platform.runLater(unlockView::focusPassword);
    }

    private void showVaultView(
            Path path,
            VaultData vault,
            char[] masterPassword,
            String algorithmId,
            String initialGroupId,
            String initialStatus
    ) {
        if (unlockView != null) {
            unlockView.dispose();
            unlockView = null;
        }
        currentVaultPath = path.toAbsolutePath().normalize();
        vaultView = new VaultView(
                storage,
                i18n,
                themeManager,
                iconStore,
                currentVaultPath,
                vault,
                masterPassword,
                algorithmId,
                initialGroupId,
                initialStatus,
                sessionStore.openVaults(),
                new VaultView.VaultActions() {
                    @Override
                    public void onSelectVault(Path targetPath, String targetGroupId) {
                        selectVault(targetPath, targetGroupId);
                    }

                    @Override
                    public void onOpenOrCreateVault(Path chosenPath) {
                        openOrCreateVault(chosenPath);
                    }

                    @Override
                    public void onLockVault(Path targetPath) {
                        lockVault(targetPath);
                    }

                    @Override
                    public void onLockAllVaults() {
                        lockAllVaults();
                    }

                    @Override
                    public void onCloseVault(Path targetPath) {
                        closeVault(targetPath);
                    }

                    @Override
                    public CompletableFuture<List<VaultView.GroupSummary>> loadVaultGroups(Path targetPath) {
                        return loadRemoteVaultGroupsAsync(targetPath);
                    }

                    @Override
                    public void onOpenGenerator(Consumer<String> onApplyPassword) {
                        showGeneratorView(onApplyPassword);
                    }
                }
        );
        applyRoot(vaultView);
    }

    private CompletableFuture<List<VaultView.GroupSummary>> loadRemoteVaultGroupsAsync(Path targetPath) {
        Path normalized = targetPath.toAbsolutePath().normalize();
        return CompletableFuture.supplyAsync(() -> {
            Optional<char[]> restored = sessionStore.restorePassword(normalized);
            if (restored.isEmpty()) {
                throw new IllegalStateException("Vault is locked");
            }
            char[] password = restored.get();
            try {
                VaultStorage.LoadedVault loaded = storage.load(normalized, password);
                VaultData data = loaded.vault();
                List<VaultView.GroupSummary> result = new ArrayList<>();
                for (PasswordGroup group : data.groups()) {
                    result.add(new VaultView.GroupSummary(group, data.countForGroup(group.id())));
                }
                return List.copyOf(result);
            } catch (Exception e) {
                throw new IllegalStateException("Failed to load groups for " + normalized, e);
            } finally {
                Arrays.fill(password, '\0');
            }
        }, previewExecutor);
    }

    private void selectVault(Path targetPath, String targetGroupId) {
        Path normalized = targetPath.toAbsolutePath().normalize();
        if (vaultView != null && normalized.equals(currentVaultPath)) {
            return;
        }
        if (sessionStore.isUnlocked(normalized)) {
            autoUnlockVault(normalized, targetGroupId);
        } else {
            sessionStore.setActiveVault(normalized);
            showUnlockView(normalized, null);
        }
    }

    private void openOrCreateVault(Path chosenPath) {
        Path normalized = chosenPath.toAbsolutePath().normalize();
        if (vaultView != null && normalized.equals(currentVaultPath)) {
            return;
        }
        if (sessionStore.isUnlocked(normalized)) {
            autoUnlockVault(normalized, null);
        } else {
            showUnlockView(normalized, null);
        }
    }

    private void lockVault(Path targetPath) {
        Path normalized = targetPath.toAbsolutePath().normalize();
        sessionStore.lockVault(normalized);
        if (normalized.equals(currentVaultPath)) {
            showUnlockView(normalized, null);
        } else if (vaultView != null) {
            vaultView.updateOpenVaults(sessionStore.openVaults());
        } else if (unlockView != null) {
            unlockView.updateOpenVaults(sessionStore.openVaults());
        }
    }

    private void lockAllVaults() {
        sessionStore.lockAll();
        showUnlockView(currentVaultPath, null);
    }

    private void closeVault(Path targetPath) {
        Path normalized = targetPath.toAbsolutePath().normalize();
        Path displayedPath = unlockView != null ? unlockView.currentVaultPath() : currentVaultPath;
        boolean wasActive = normalized.equals(displayedPath);
        Optional<Path> nextActive = sessionStore.closeVault(normalized);
        if (wasActive) {
            if (nextActive.isPresent()) {
                Path next = nextActive.get();
                if (sessionStore.isUnlocked(next)) {
                    autoUnlockVault(next, null);
                } else {
                    showUnlockView(next, null);
                }
            } else {
                showUnlockView(VaultStorage.defaultVaultPath(), null);
            }
        } else if (vaultView != null) {
            vaultView.updateOpenVaults(sessionStore.openVaults());
        } else if (unlockView != null) {
            unlockView.updateOpenVaults(sessionStore.openVaults());
        }
    }

    private void applyRoot(Parent root) {
        themeManager.applyTo(root);
        Scene scene = primaryStage.getScene();
        if (scene == null) {
            scene = new Scene(root, 1140, 700);
            URL stylesheet = getClass().getResource("/styles/app.css");
            if (stylesheet != null) {
                scene.getStylesheets().add(stylesheet.toExternalForm());
            }
            primaryStage.setScene(scene);
        } else {
            scene.setRoot(root);
        }
    }

    private record AutoUnlockResult(VaultData vault, char[] password, String algorithmId, int removedDuplicates) {
    }
}
