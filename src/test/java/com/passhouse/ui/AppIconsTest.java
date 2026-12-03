package com.passhouse.ui;

import javafx.application.Platform;
import javafx.scene.control.Dialog;
import javafx.scene.image.Image;
import javafx.scene.image.PixelReader;
import javafx.stage.Stage;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

final class AppIconsTest {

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
        assertTrue(latch.await(10, TimeUnit.SECONDS), "FX task timed out");
        if (error.get() != null) {
            throw new AssertionError("FX task failed", error.get());
        }
    }

    @Test
    void loadsCircularEdgeToEdgeIconsAtAllStandardSizes() {
        List<Image> icons = AppIcons.windowIcons();
        assertEquals(List.of(16.0, 24.0, 32.0, 48.0, 64.0, 128.0, 256.0),
                icons.stream().map(Image::getWidth).toList());

        for (Image icon : icons) {
            assertFalse(icon.isError());
            assertEquals(icon.getWidth(), icon.getHeight(), 0.01);
        }

        Image large = icons.getLast();
        PixelReader reader = large.getPixelReader();
        assertNotNull(reader);
        int size = (int) large.getWidth();
        int mid = size / 2;

        // Corners outside the inscribed circle must remain transparent.
        assertEquals(0, reader.getArgb(0, 0) >>> 24);
        assertEquals(0, reader.getArgb(size - 1, 0) >>> 24);
        assertEquals(0, reader.getArgb(0, size - 1) >>> 24);
        assertEquals(0, reader.getArgb(size - 1, size - 1) >>> 24);

        // Cardinal tangent points must be visible along all four square edges.
        assertTrue((reader.getArgb(mid, 0) >>> 24) > 128, "Top edge must touch square border");
        assertTrue((reader.getArgb(mid, size - 1) >>> 24) > 128, "Bottom edge must touch square border");
        assertTrue((reader.getArgb(0, mid) >>> 24) > 128, "Left edge must touch square border");
        assertTrue((reader.getArgb(size - 1, mid) >>> 24) > 128, "Right edge must touch square border");
    }

    @Test
    void appliesWindowIconsToStagesAndDialogs() throws Exception {
        ThemeManager themeManager = new ThemeManager(tempDir.resolve("ui.properties"));
        runOnFx(() -> {
            Stage stage = new Stage();
            AppIcons.applyTo(stage);
            assertEquals(AppIcons.windowIcons().size(), stage.getIcons().size());

            Dialog<Void> dialog = new Dialog<>();
            themeManager.applyToDialog(dialog);
            Stage dialogStage = (Stage) dialog.getDialogPane().getScene().getWindow();
            assertEquals(AppIcons.windowIcons().size(), dialogStage.getIcons().size());
        });
    }
}
