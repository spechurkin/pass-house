package com.passhouse.ui;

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
import javafx.scene.control.*;
import javafx.scene.image.PixelReader;
import javafx.scene.image.WritableImage;
import javafx.scene.layout.Region;
import javafx.scene.text.Text;
import javafx.stage.Stage;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.imageio.ImageIO;
import java.awt.image.BufferedImage;
import java.io.File;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

final class VaultUiSmokeTest {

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

    private static void snapshotIfRequested(String dir, String fileName, Scene scene) {
        if (dir == null || dir.isBlank()) {
            return;
        }
        try {
            Path outDir = Path.of(dir);
            Files.createDirectories(outDir);
            WritableImage fxImg = scene.snapshot(null);
            int w = (int) Math.round(fxImg.getWidth());
            int h = (int) Math.round(fxImg.getHeight());
            BufferedImage buf = new BufferedImage(w, h, BufferedImage.TYPE_INT_ARGB);
            PixelReader reader = fxImg.getPixelReader();
            for (int y = 0; y < h; y++) {
                for (int x = 0; x < w; x++) {
                    buf.setRGB(x, y, reader.getArgb(x, y));
                }
            }
            ImageIO.write(buf, "png", new File(outDir.resolve(fileName).toString()));
        } catch (Exception e) {
            throw new RuntimeException("Failed to write snapshot " + fileName, e);
        }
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
    void exercisesVaultAndUnlockViewsAcrossThemesAndBreakpoints() throws Exception {
        Path vaultA = tempDir.resolve("personal.phdb");
        Path vaultB = tempDir.resolve("work.phdb");
        Path vaultLocked = tempDir.resolve("archive.phdb");
        Path prefs = tempDir.resolve("ui.properties");
        Path iconsDir = tempDir.resolve("icons");

        VaultStorage storage = new VaultStorage(new CipherRegistry(new AesGcmPbkdf2Cipher(20_000)));
        VaultData dataA = VaultData.createDefault();
        PasswordGroup finance = dataA.addGroup("Finance", "bank");
        PasswordGroup dev = dataA.addGroup("Dev & Cloud", "code");
        dataA.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://github.com", "octocat", "Gh!Pass2026", List.of("dev", "git"), "Main"
        ));
        dataA.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://mail.proton.me", "user@proton.me", "Pr0t0n#99", List.of("mail"), ""
        ));
        dataA.addEntry(PasswordEntry.create(
                finance.id(), "https://bank.example.com", "client42", "B@nk#7741", List.of("cards"), ""
        ));
        dataA.addEntry(PasswordEntry.create(
                dev.id(), "https://dash.cloudflare.com", "ops@example.org", "Cf!99123", List.of("dns", "prod"), ""
        ));
        storage.save(vaultA, dataA, "pw".toCharArray());

        VaultData dataB = VaultData.createDefault();
        PasswordGroup prod = dataB.addGroup("Production", "shield");
        List<VaultView.GroupSummary> workSummaries = List.of(
                new VaultView.GroupSummary(dataB.groups().get(0), 4),
                new VaultView.GroupSummary(prod, 7)
        );

        List<VaultSessionStore.OpenVault> openVaults = List.of(
                new VaultSessionStore.OpenVault(vaultA, true),
                new VaultSessionStore.OpenVault(vaultB, true),
                new VaultSessionStore.OpenVault(vaultLocked, false)
        );

        String envDir = System.getenv("PM_SNAPSHOT_DIR");
        final String snapshotDirProp = (envDir != null && !envDir.isBlank())
                ? envDir
                : System.getProperty("pm.snapshotDir", "");

        runOnFx(() -> {
            I18n i18n = new I18n(prefs);
            i18n.setLocale(Locale.forLanguageTag("ru"));
            ThemeManager themeManager = new ThemeManager(prefs);
            GroupIconStore iconStore = new GroupIconStore(iconsDir);

            VaultView view = new VaultView(
                    storage,
                    i18n,
                    themeManager,
                    iconStore,
                    vaultA,
                    dataA,
                    "pw".toCharArray(),
                    AesGcmPbkdf2Cipher.ALGORITHM_ID,
                    null,
                    "Готово",
                    openVaults,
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
                            return CompletableFuture.completedFuture(workSummaries);
                        }
                    }
            );

            // Verify no CSS ClassCastException warnings when applying stylesheet before theme class is set
            java.io.ByteArrayOutputStream errCapture = new java.io.ByteArrayOutputStream();
            java.io.PrintStream originalErr = System.err;
            System.setErr(new java.io.PrintStream(errCapture, true, java.nio.charset.StandardCharsets.UTF_8));
            Scene scene;
            Stage stage;
            try {
                scene = new Scene(view, 1140, 700);
                URL css = VaultView.class.getResource("/styles/app.css");
                assertNotNull(css);
                scene.getStylesheets().add(css.toExternalForm());

                stage = new Stage();
                stage.setScene(scene);
                stage.show();
                view.applyCss();
                view.layout();

                themeManager.applyTo(view);
                view.applyCss();
                view.layout();
            } finally {
                System.setErr(originalErr);
            }
            String cssStderr = errCapture.toString(java.nio.charset.StandardCharsets.UTF_8);
            assertFalse(cssStderr.contains("ClassCastException"), "CSS parsing should not emit ClassCastException: " + cssStderr);

            // Verify app title and cipher badge are removed, and settings bar sits at bottom of sidebar
            assertTrue(view.lookupAll(".app-title").isEmpty(), "App title should be removed from VaultView");
            assertTrue(view.lookupAll(".cipher-badge").isEmpty(), "Cipher badge should be removed from VaultView");
            assertEquals(1, view.lookupAll(".top-bar .icon-only-button").size(),
                    "Top bar should only have active group icon button");
            Button sidebarSettingsBtn = (Button) view.lookup(".sidebar-footer .settings-button");
            assertNotNull(sidebarSettingsBtn, "Settings bar should be present at bottom of sidebar");
            assertEquals("Настройки", sidebarSettingsBtn.getText());

            // Exercise SettingsDialog: switch theme to dark and language to English, then restore RU
            Dialog<Void> settingsDialog = SettingsDialog.createDialog(stage, i18n, themeManager);
            settingsDialog.show();
            DialogPane settingsPane = settingsDialog.getDialogPane();
            settingsPane.applyCss();
            settingsPane.layout();
            assertEquals("Настройки", settingsDialog.getTitle());

            Button settingsCloseBtn = (Button) settingsPane.lookup(".primary-button");
            assertNotNull(settingsCloseBtn, "Settings dialog should expose primary Close button");
            settingsCloseBtn.requestFocus();
            settingsPane.applyCss();
            settingsPane.layout();
            Text settingsCloseText = (Text) settingsCloseBtn.lookup(".text");
            assertNotNull(settingsCloseText, "Close button should render label text");
            assertEquals("Закрыть", settingsCloseText.getText(),
                    "Focused Close button text should not be truncated on initial Russian layout");
            assertEquals(Region.USE_COMPUTED_SIZE, settingsCloseBtn.getPrefWidth(),
                    "Close button prefWidth should stay computed rather than frozen by ButtonBar");
            assertTrue(settingsCloseBtn.getWidth() >= settingsCloseBtn.prefWidth(-1) - 0.5,
                    "Close button width should fit its label: width=" + settingsCloseBtn.getWidth()
                            + ", pref=" + settingsCloseBtn.prefWidth(-1));

            List<ToggleButton> themeButtons = settingsPane.lookupAll(".theme-option-button").stream()
                    .map(ToggleButton.class::cast)
                    .toList();
            assertEquals(2, themeButtons.size(), "Settings dialog should expose Light and Dark theme buttons");
            ToggleButton darkBtn = themeButtons.stream()
                    .filter(btn -> btn.getUserData() == ThemeManager.Theme.DARK)
                    .findFirst()
                    .orElseThrow();
            darkBtn.fire();
            assertTrue(themeManager.isDark(), "Selecting Dark in Settings should enable dark theme");
            assertTrue(settingsPane.getStyleClass().contains("theme-dark"));

            @SuppressWarnings("unchecked")
            ComboBox<Locale> langBox = (ComboBox<Locale>) settingsPane.lookup(".combo-box");
            assertNotNull(langBox, "Language ComboBox should be present in SettingsDialog");
            langBox.setValue(Locale.ENGLISH);
            settingsPane.applyCss();
            settingsPane.layout();
            assertEquals(Locale.ENGLISH, i18n.locale());
            assertEquals("Settings", settingsDialog.getTitle(), "Open Settings dialog should re-translate live");
            assertEquals("Close", settingsCloseText.getText(), "Close button should re-translate without truncation");
            langBox.setValue(Locale.forLanguageTag("ru"));
            settingsCloseBtn.requestFocus();
            settingsPane.applyCss();
            settingsPane.layout();
            assertEquals("Настройки", settingsDialog.getTitle());
            assertEquals("Закрыть", settingsCloseText.getText(),
                    "Close button should expand to fit Russian text after live language switch");
            assertTrue(settingsCloseBtn.getWidth() >= settingsCloseBtn.prefWidth(-1) - 0.5,
                    "Close button width should fit Russian label after switch: width=" + settingsCloseBtn.getWidth()
                            + ", pref=" + settingsCloseBtn.prefWidth(-1));
            settingsDialog.close();

            // Also verify opening SettingsDialog in English and switching live to Russian expands Close button
            i18n.setLocale(Locale.ENGLISH);
            Dialog<Void> enToRuDialog = SettingsDialog.createDialog(stage, i18n, themeManager);
            enToRuDialog.show();
            DialogPane enToRuPane = enToRuDialog.getDialogPane();
            enToRuPane.applyCss();
            enToRuPane.layout();
            @SuppressWarnings("unchecked")
            ComboBox<Locale> enToRuLangBox = (ComboBox<Locale>) enToRuPane.lookup(".combo-box");
            Button enToRuCloseBtn = (Button) enToRuPane.lookup(".primary-button");
            enToRuLangBox.setValue(Locale.forLanguageTag("ru"));
            enToRuCloseBtn.requestFocus();
            enToRuPane.applyCss();
            enToRuPane.layout();
            Text enToRuCloseText = (Text) enToRuCloseBtn.lookup(".text");
            assertEquals("Закрыть", enToRuCloseText.getText(),
                    "Close button opened in English must stretch to fit Russian label on live switch");
            assertTrue(enToRuCloseBtn.getWidth() >= enToRuCloseBtn.prefWidth(-1) - 0.5,
                    "Close button width after EN->RU switch should fit label: width=" + enToRuCloseBtn.getWidth()
                            + ", pref=" + enToRuCloseBtn.prefWidth(-1));
            enToRuDialog.close();

            // Restore Light theme for the light-mode snapshot below
            themeManager.setTheme(ThemeManager.Theme.LIGHT);
            themeManager.applyTo(view);

            // Expand second unlocked vault ("work.phdb") in sidebar
            Button workVaultBtn = findButtonByAccessibleText(view, "work.phdb");
            assertNotNull(workVaultBtn, "Second open vault button should exist in sidebar");
            workVaultBtn.fire();
            view.applyCss();
            view.layout();

            snapshotIfRequested(snapshotDirProp, "vault-light.png", scene);

            // Switch to Dark theme
            themeManager.toggle();
            themeManager.applyTo(view);
            assertTrue(view.getStyleClass().contains("theme-dark"));
            view.applyCss();
            view.layout();
            snapshotIfRequested(snapshotDirProp, "vault-dark.png", scene);

            // Exercise quick-add form
            TextField urlField = (TextField) view.lookup(".quick-add-bar .text-field");
            PasswordField passField = (PasswordField) view.lookup(".quick-add-bar .password-field");
            Button addBtn = (Button) view.lookup(".quick-add-bar .primary-button");
            assertNotNull(urlField);
            assertNotNull(passField);
            assertNotNull(addBtn);
            urlField.setText("https://linear.app");
            passField.setText("Sup3r$ecret");
            addBtn.fire();

            TableView<?> table = (TableView<?>) view.lookup(".table-view");
            assertNotNull(table);
            assertEquals(3, table.getItems().size(), "Quick-add should add entry to active group table");

            // Exercise sidebar collapse via toggle button
            Button toggleSidebarBtn = (Button) view.lookup(".sidebar-header .icon-only-button");
            assertNotNull(toggleSidebarBtn);
            var expandedToggleBounds = toggleSidebarBtn.getBoundsInLocal();
            var expandedGraphicBounds = toggleSidebarBtn.getGraphic().getBoundsInLocal();
            toggleSidebarBtn.fire();
            view.applyCss();
            view.layout();
            assertTrue(view.lookup(".sidebar-panel").getStyleClass().contains("sidebar-panel-collapsed"));
            assertTrue(sidebarSettingsBtn.getStyleClass().contains("sidebar-settings-btn-compact"));
            assertTrue(sidebarSettingsBtn.isVisible());

            Button firstCompactGroupBtn = (Button) view.lookup(".sidebar-group-btn-compact");
            assertNotNull(firstCompactGroupBtn, "Compact rail should render group icon buttons");
            var toggleBounds = toggleSidebarBtn.localToScene(toggleSidebarBtn.getBoundsInLocal());
            var groupBounds = firstCompactGroupBtn.localToScene(firstCompactGroupBtn.getBoundsInLocal());
            assertEquals(expandedToggleBounds.getWidth(), toggleBounds.getWidth(), 0.5, "Toggle width should stay constant");
            assertEquals(expandedToggleBounds.getHeight(), toggleBounds.getHeight(), 0.5, "Toggle height should stay constant");
            assertEquals(expandedGraphicBounds.getWidth(), toggleSidebarBtn.getGraphic().getBoundsInLocal().getWidth(), 0.5, "Toggle icon size should stay constant");
            assertEquals(groupBounds.getWidth(), toggleBounds.getWidth(), 0.5, "Collapsed toggle width should match rail icons");
            assertEquals(groupBounds.getHeight(), toggleBounds.getHeight(), 0.5, "Collapsed toggle height should match rail icons");
            double toggleCenterX = toggleBounds.getMinX() + toggleBounds.getWidth() / 2.0;
            double groupCenterX = groupBounds.getMinX() + groupBounds.getWidth() / 2.0;
            assertEquals(groupCenterX, toggleCenterX, 0.5, "Collapsed toggle should share horizontal axis with rail icons");

            // Narrow viewport check (compact width)
            stage.setWidth(700);
            view.applyCss();
            view.layout();
            snapshotIfRequested(snapshotDirProp, "vault-compact-dark.png", scene);

            // Expand sidebar back
            toggleSidebarBtn.fire();
            assertFalse(view.lookup(".sidebar-panel").getStyleClass().contains("sidebar-panel-collapsed"));

            // Verify UnlockView in dark mode
            UnlockView unlockView = new UnlockView(
                    storage,
                    i18n,
                    themeManager,
                    vaultA,
                    openVaults,
                    null,
                    (p, v, pw, alg, created, dupes) -> {
                    },
                    p -> {
                    },
                    p -> {
                    }
            );
            themeManager.applyTo(unlockView);
            scene.setRoot(unlockView);
            stage.setWidth(920);
            stage.setHeight(620);
            unlockView.applyCss();
            unlockView.layout();
            assertTrue(unlockView.lookupAll(".cipher-badge").isEmpty(), "Cipher badge should be removed from UnlockView");
            assertNotNull(unlockView.lookup(".settings-button"), "Settings button should be present in UnlockView");
            assertEquals(1, unlockView.lookupAll(".icon-only-button").size(), "UnlockView should only have settings icon button");
            snapshotIfRequested(snapshotDirProp, "unlock-dark.png", scene);

            view.flushAndClose();
            unlockView.dispose();
            stage.close();
        });
    }
}
