package com.passhouse.ui;

import com.passhouse.audit.PasswordAuditService;
import com.passhouse.audit.TestAuditServiceFactory;
import com.passhouse.crypto.AesGcmPbkdf2Cipher;
import com.passhouse.crypto.CipherRegistry;
import com.passhouse.model.VaultData;
import com.passhouse.storage.GroupIconStore;
import com.passhouse.storage.VaultSessionStore;
import com.passhouse.storage.VaultStorage;
import com.sun.net.httpserver.HttpServer;
import javafx.application.Platform;
import javafx.scene.Scene;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.TextField;
import javafx.scene.control.ToggleButton;
import javafx.scene.layout.HBox;
import javafx.stage.Stage;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.*;

final class PasswordGeneratorViewTest {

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
                // Toolkit already started.
            }
            Platform.setImplicitExit(false);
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

    private static void waitUntil(BooleanSupplier condition, long timeoutMs) throws Exception {
        long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            AtomicBoolean met = new AtomicBoolean(false);
            runOnFx(() -> met.set(condition.getAsBoolean()));
            if (met.get()) {
                return;
            }
            Thread.sleep(30);
        }
        fail("Timed out waiting for condition");
    }

    @Test
    void generatesWithDeduplicatedAllowedCharsFieldChecksUserPasswordAndSwitchesLocale() throws Exception {
        String leakedPassword = "password";
        String leakedHash = PasswordAuditService.sha1Hex(leakedPassword);
        String leakedPrefix = leakedHash.substring(0, 5);
        String leakedSuffix = leakedHash.substring(5);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/range/", exchange -> {
            String prefix = exchange.getRequestURI().getPath().substring("/range/".length());
            String payload = prefix.equals(leakedPrefix)
                    ? leakedSuffix + ":12345\r\n"
                    : "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA:0\r\n";
            byte[] bytes = payload.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(bytes);
            }
        });
        server.start();

        Path prefs = tempDir.resolve("ui.properties");
        URI baseUri = URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/range/");
        PasswordAuditService auditService = TestAuditServiceFactory.localHttp(baseUri);

        AtomicBoolean backCalled = new AtomicBoolean(false);
        AtomicReference<String> appliedPassword = new AtomicReference<>();
        AtomicReference<PasswordGeneratorView> viewRef = new AtomicReference<>();
        AtomicReference<Stage> stageRef = new AtomicReference<>();
        AtomicReference<I18n> i18nRef = new AtomicReference<>();

        try {
            runOnFx(() -> {
                I18n i18n = new I18n(prefs);
                i18n.setLocale(Locale.forLanguageTag("ru"));
                i18nRef.set(i18n);
                ThemeManager themeManager = new ThemeManager(prefs);

                PasswordGeneratorView view = new PasswordGeneratorView(
                        i18n,
                        themeManager,
                        auditService,
                        true,
                        () -> backCalled.set(true),
                        appliedPassword::set
                );
                viewRef.set(view);

                Scene scene = new Scene(view, 920, 680);
                URL css = PasswordGeneratorView.class.getResource("/styles/app.css");
                assertNotNull(css);
                scene.getStylesheets().add(css.toExternalForm());
                themeManager.applyTo(view);

                Stage stage = new Stage();
                stage.setScene(scene);
                stage.show();
                stageRef.set(stage);
                view.applyCss();
                view.layout();

                TextField outputField = (TextField) view.lookup(".generator-output-field");
                assertNotNull(outputField);
                assertTrue(outputField.isEditable(), "Output field must accept user password input for checking");
                assertEquals(20, outputField.getText().length(), "Default generated password should be 20 chars");

                // Single allowed-characters field must reject duplicate characters on edit/paste
                TextField alphabetField = (TextField) view.lookup(".generator-alphabet-field");
                assertNotNull(alphabetField);
                assertEquals(94, alphabetField.getText().length(), "Default alphabet should contain 94 unique printable ASCII chars");
                alphabetField.setText("AABBC112233!!");
                assertEquals("ABC123!", alphabetField.getText(), "Duplicate characters must not be accepted into allowed chars field");
                alphabetField.appendText("A");
                assertEquals("ABC123!", alphabetField.getText(), "Typing an existing character must be ignored");
                alphabetField.appendText("Z");
                assertEquals("ABC123!Z", alphabetField.getText(), "New unique character must be appended");

                String customGenerated = outputField.getText();
                assertEquals(20, customGenerated.length());
                for (int i = 0; i < customGenerated.length(); i++) {
                    assertTrue("ABC123!Z".indexOf(customGenerated.charAt(i)) >= 0,
                            "Generated password must only use characters from allowedCharsField");
                }

                // Switch to Passphrase mode
                ToggleButton phraseBtn = (ToggleButton) view.lookup(".generator-mode-phrase");
                assertNotNull(phraseBtn);
                phraseBtn.fire();
                assertTrue(outputField.getText().contains("-"), "Default passphrase should use hyphen separator");
                assertTrue(outputField.getText().length() >= 8);

                // User enters a known compromised password directly in the same output field
                outputField.setText(leakedPassword);
                Label strengthBadge = (Label) view.lookup(".generator-strength-badge");
                assertNotNull(strengthBadge);
                assertTrue(strengthBadge.getStyleClass().contains("status-badge-danger"),
                        "Weak user password should show danger strength badge");

                // Trigger online HIBP check
                Button checkBtn = (Button) view.lookup(".generator-check-btn");
                assertNotNull(checkBtn);
                checkBtn.fire();
            });

            waitUntil(() -> {
                Label badge = (Label) viewRef.get().lookup(".generator-breach-badge");
                return badge != null && badge.getStyleClass().contains("status-badge-danger");
            }, 5000);

            runOnFx(() -> {
                PasswordGeneratorView view = viewRef.get();
                TextField outputField = (TextField) view.lookup(".generator-output-field");
                Button checkBtn = (Button) view.lookup(".generator-check-btn");

                ToggleButton charsBtn = (ToggleButton) view.lookup(".generator-mode-chars");
                charsBtn.fire();
                assertEquals(20, outputField.getText().length());
                assertNotEquals(leakedPassword, outputField.getText());
                checkBtn.fire();
            });

            waitUntil(() -> {
                Label badge = (Label) viewRef.get().lookup(".generator-breach-badge");
                return badge != null && badge.getStyleClass().contains("status-badge-ok");
            }, 5000);

            runOnFx(() -> {
                PasswordGeneratorView view = viewRef.get();
                TextField outputField = (TextField) view.lookup(".generator-output-field");
                String current = outputField.getText();

                i18nRef.get().setLocale(Locale.ENGLISH);
                Button backBtn = (Button) view.lookup(".generator-back-btn");
                assertEquals("Vault", backBtn.getText());

                Button useBtn = (Button) view.lookup(".generator-use-btn");
                assertNotNull(useBtn);
                assertTrue(useBtn.isVisible());
                useBtn.fire();
                assertEquals(current, appliedPassword.get());

                backBtn.fire();
                assertTrue(backCalled.get());

                view.dispose();
                stageRef.get().close();
            });
        } finally {
            server.stop(0);
        }
    }

    @Test
    void vaultViewRemovesQuickAddBoltIconAndExposesSidebarGeneratorTrigger() throws Exception {
        Path vaultPath = tempDir.resolve("gen-nav.phdb");
        Path prefs = tempDir.resolve("nav-ui.properties");
        Path iconsDir = tempDir.resolve("nav-icons");

        VaultStorage storage = new VaultStorage(new CipherRegistry(new AesGcmPbkdf2Cipher(20_000)));
        VaultData data = VaultData.createDefault();
        storage.save(vaultPath, data, "pw".toCharArray());

        runOnFx(() -> {
            I18n i18n = new I18n(prefs);
            ThemeManager themeManager = new ThemeManager(prefs);
            GroupIconStore iconStore = new GroupIconStore(iconsDir);

            AtomicBoolean sidebarGeneratorOpened = new AtomicBoolean(false);

            VaultView vaultView = new VaultView(
                    storage,
                    i18n,
                    themeManager,
                    iconStore,
                    vaultPath,
                    data,
                    "pw".toCharArray(),
                    AesGcmPbkdf2Cipher.ALGORITHM_ID,
                    null,
                    "Ready",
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

                        @Override
                        public void onOpenGenerator(Consumer<String> onApplyPassword) {
                            sidebarGeneratorOpened.set(true);
                        }
                    }
            );

            HBox quickAddBar = (HBox) vaultView.lookup(".quick-add-bar");
            assertNotNull(quickAddBar);
            assertNull(quickAddBar.lookup(".icon-only-button"), "Quick-add bolt icon button must be removed");
            assertEquals(5, quickAddBar.getChildren().size(), "Quick-add bar should contain 4 fields + Add button");

            Button sidebarGenBtn = (Button) vaultView.lookup(".generator-nav-button");
            assertNotNull(sidebarGenBtn, "VaultView sidebar should contain Generator mode button");
            sidebarGenBtn.fire();
            assertTrue(sidebarGeneratorOpened.get());
            vaultView.flushAndClose();

            AtomicBoolean unlockGeneratorOpened = new AtomicBoolean(false);
            UnlockView unlockView = new UnlockView(
                    storage,
                    i18n,
                    themeManager,
                    vaultPath,
                    List.of(),
                    null,
                    (p, v, pw, alg, created, dupes) -> {
                    },
                    p -> {
                    },
                    p -> {
                    },
                    () -> unlockGeneratorOpened.set(true)
            );
            Button unlockGenBtn = (Button) unlockView.lookup(".unlock-generator-btn");
            assertNotNull(unlockGenBtn, "UnlockView should expose Generator mode button when callback provided");
            assertTrue(unlockGenBtn.isVisible());
            unlockGenBtn.fire();
            assertTrue(unlockGeneratorOpened.get());
            unlockView.dispose();
        });
    }

    @Test
    void topBarControlsAndActionButtonsShareEqualHeight() throws Exception {
        Path prefs = tempDir.resolve("ui-heights.properties");
        runOnFx(() -> {
            I18n i18n = new I18n(prefs);
            i18n.setLocale(Locale.forLanguageTag("ru"));
            ThemeManager themeManager = new ThemeManager(prefs);
            PasswordGeneratorView view = new PasswordGeneratorView(
                    i18n, themeManager, new PasswordAuditService(), true, () -> {
            }, pwd -> {
            });

            Scene scene = new Scene(view, 920, 680);
            URL css = PasswordGeneratorView.class.getResource("/styles/app.css");
            assertNotNull(css);
            scene.getStylesheets().add(css.toExternalForm());
            themeManager.applyTo(view);

            Stage stage = new Stage();
            stage.setScene(scene);
            try {
                stage.show();
                view.applyCss();
                view.layout();

                double backHeight = view.lookup(".generator-back-btn").getLayoutBounds().getHeight();
                double badgeHeight = view.lookup(".generator-title-badge").getLayoutBounds().getHeight();
                double settingsHeight = view.lookup(".settings-button").getLayoutBounds().getHeight();
                assertEquals(badgeHeight, backHeight, 0.5, "Back button must match title badge height");
                assertEquals(badgeHeight, settingsHeight, 0.5, "Settings button must match title badge height");

                double regenHeight = view.lookup(".generator-regenerate-btn").getLayoutBounds().getHeight();
                double copyHeight = view.lookup(".generator-copy-btn").getLayoutBounds().getHeight();
                assertEquals(regenHeight, copyHeight, 0.5, "Copy button must match regenerate button height");
            } finally {
                view.dispose();
                stage.close();
            }
        });
    }
}
