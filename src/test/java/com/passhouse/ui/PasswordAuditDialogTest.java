package com.passhouse.ui;

import com.passhouse.audit.PasswordAuditService;
import com.passhouse.audit.PasswordAuditService.BreachResult;
import com.passhouse.audit.PasswordAuditService.BreachState;
import com.passhouse.crypto.AesGcmPbkdf2Cipher;
import com.passhouse.crypto.CipherRegistry;
import com.passhouse.model.PasswordEntry;
import com.passhouse.model.PasswordGroup;
import com.passhouse.model.VaultData;
import com.passhouse.storage.GroupIconStore;
import com.passhouse.storage.VaultSessionStore;
import com.passhouse.storage.VaultStorage;
import javafx.application.Platform;
import javafx.scene.Node;
import javafx.scene.Parent;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Dialog;
import javafx.scene.control.TableView;
import javafx.scene.control.ToggleButton;
import javafx.stage.Stage;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URL;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

final class PasswordAuditDialogTest {

    private static final AtomicBoolean FX_STARTED = new AtomicBoolean(false);

    @TempDir
    Path tempDir;

    @BeforeAll
    static void initJavaFx() throws Exception {
        if (FX_STARTED.compareAndSet(false, true)) {
            CountDownLatch latch = new CountDownLatch(1);
            try {
                Platform.startup(latch::countDown);
                assertTrue(latch.await(10, TimeUnit.SECONDS), "JavaFX platform startup timed out");
            } catch (IllegalStateException alreadyRunning) {
                // Toolkit already initialized by another test.
            }
            Platform.setImplicitExit(false);
        }
    }

    private static Button findButtonByAccessibleText(Parent root, String expected) {
        for (Node node : root.lookupAll(".button")) {
            if (node instanceof Button btn && expected.equals(btn.getAccessibleText())) {
                return btn;
            }
        }
        return null;
    }

    private static void runOnFx(Runnable action) throws Exception {
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<Throwable> error = new AtomicReference<>();
        Platform.runLater(() -> {
            try {
                action.run();
            } catch (Throwable t) {
                error.set(t);
            } finally {
                latch.countDown();
            }
        });
        assertTrue(latch.await(15, TimeUnit.SECONDS), "FX action timed out");
        if (error.get() != null) {
            if (error.get() instanceof Exception ex) {
                throw ex;
            }
            throw new AssertionError(error.get());
        }
    }

    @Test
    void displaysDuplicatesAndCachedBreachesAcrossThemesAndUpdatesVaultAuditButton() throws Exception {
        Path vaultPath = tempDir.resolve("audit.phdb");
        Path prefs = tempDir.resolve("ui.properties");
        Path iconsDir = tempDir.resolve("icons");

        VaultStorage storage = new VaultStorage(new CipherRegistry(new AesGcmPbkdf2Cipher(20_000)));
        VaultData data = VaultData.createDefault();
        PasswordGroup work = data.addGroup("Work", "briefcase");

        data.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://github.com", "alice", "ReuseMe!2026", List.of("dev"), ""
        ));
        data.addEntry(PasswordEntry.create(
                work.id(), "https://gitlab.com", "alice", "ReuseMe!2026", List.of("work"), ""
        ));
        data.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://example.org", "bob", "password", List.of(), ""
        ));
        data.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://safe.example.org", "carol", "UniqueStrong#9876", List.of(), ""
        ));

        runOnFx(() -> {
            I18n i18n = new I18n();
            i18n.setLocale(Locale.forLanguageTag("ru"));
            ThemeManager themeManager = new ThemeManager(prefs);
            GroupIconStore iconStore = new GroupIconStore(iconsDir);

            VaultView view = new VaultView(
                    storage,
                    i18n,
                    themeManager,
                    iconStore,
                    new PasswordAuditService(),
                    vaultPath,
                    data,
                    "master".toCharArray(),
                    AesGcmPbkdf2Cipher.ALGORITHM_ID,
                    null,
                    "Готово",
                    List.of(new VaultSessionStore.OpenVault(vaultPath, true)),
                    new VaultView.VaultActions() {
                        @Override
                        public void onSelectVault(Path p, String g) {
                        }

                        @Override
                        public void onOpenOrCreateVault(Path p) {
                        }

                        @Override
                        public void onLockVault(Path p) {
                        }

                        @Override
                        public void onLockAllVaults() {
                        }

                        @Override
                        public void onCloseVault(Path p) {
                        }

                        @Override
                        public CompletableFuture<List<VaultView.GroupSummary>> loadVaultGroups(Path p) {
                            return CompletableFuture.completedFuture(List.of());
                        }
                    }
            );

            Scene scene = new Scene(view, 1140, 700);
            URL css = VaultView.class.getResource("/styles/app.css");
            assertNotNull(css);
            scene.getStylesheets().add(css.toExternalForm());
            themeManager.applyTo(view);

            Stage stage = new Stage();
            stage.setScene(scene);
            stage.show();
            view.applyCss();
            view.layout();

            // Audit button should flag the 2 duplicate entries immediately on open
            Button auditBtn = findButtonByAccessibleText(view, i18n.get("toolbar.audit.tooltip"));
            assertNotNull(auditBtn, "Audit button should exist in top bar");
            assertTrue(auditBtn.getStyleClass().contains("audit-button-warning"));
            assertEquals(i18n.get("toolbar.audit.count", 2), auditBtn.getText());

            // Pre-populate breach cache for "password" and verify audit dialog content & filters
            Map<String, BreachResult> cache = new ConcurrentHashMap<>();
            cache.put(PasswordAuditService.sha1Hex("password"), BreachResult.compromised(9_999));
            cache.put(PasswordAuditService.sha1Hex("ReuseMe!2026"), BreachResult.safe());
            cache.put(PasswordAuditService.sha1Hex("UniqueStrong#9876"), BreachResult.safe());

            Dialog<Void> dialog = PasswordAuditDialog.createDialog(
                    stage,
                    i18n,
                    themeManager,
                    data,
                    new PasswordAuditService(),
                    cache,
                    entry -> {
                    },
                    entry -> {
                    },
                    () -> {
                    }
            );

            Parent dialogPane = dialog.getDialogPane();
            dialogPane.applyCss();
            dialogPane.layout();

            TableView<?> auditTable = (TableView<?>) dialogPane.lookup(".table-view");
            assertNotNull(auditTable, "Audit dialog should contain an issues table");
            assertEquals(3, auditTable.getItems().size(), "Should list 1 compromised + 2 duplicate entries");

            // Exercise filter chips: Compromised (1) and Duplicates (2)
            List<ToggleButton> filters = dialogPane.lookupAll(".tag-chip").stream()
                    .filter(ToggleButton.class::isInstance)
                    .map(ToggleButton.class::cast)
                    .toList();
            assertEquals(3, filters.size());

            filters.get(1).fire();
            assertEquals(1, auditTable.getItems().size(), "Compromised filter should show 1 entry");

            filters.get(2).fire();
            assertEquals(2, auditTable.getItems().size(), "Duplicates filter should show 2 entries");

            filters.get(0).fire();
            assertEquals(3, auditTable.getItems().size(), "All filter should show all 3 affected entries");

            // Verify peer summary excludes self and never includes passwords
            PasswordEntry first = data.entries().get(0);
            String summary = PasswordAuditDialog.formatPeerSummary(first, List.of(first, data.entries().get(1)));
            assertTrue(summary.contains("gitlab.com"));
            assertFalse(summary.contains("github.com"));
            assertFalse(summary.contains("ReuseMe!2026"));

            // Verify BreachState error state is surfaced too
            cache.put(PasswordAuditService.sha1Hex("UniqueStrong#9876"), BreachResult.error());
            Dialog<Void> errorDialog = PasswordAuditDialog.createDialog(
                    stage, i18n, themeManager, data, new PasswordAuditService(), cache, e -> {
                    }, e -> {
                    }, () -> {
                    }
            );
            TableView<?> errTable = (TableView<?>) errorDialog.getDialogPane().lookup(".table-view");
            assertEquals(4, errTable.getItems().size(), "Failed breach checks must remain visible as check errors");
            assertEquals(BreachState.ERROR, cache.get(PasswordAuditService.sha1Hex("UniqueStrong#9876")).state());

            view.flushAndClose();
            stage.close();
        });
    }
}
