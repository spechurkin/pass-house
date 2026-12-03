package com.passhouse.ui;

import javafx.scene.Scene;
import javafx.scene.control.Dialog;
import javafx.scene.control.DialogPane;
import javafx.scene.image.Image;
import javafx.stage.Stage;
import javafx.stage.Window;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

/**
 * Loads bundled raster application icons for native window titlebars, dialogs, and taskbars.
 */
public final class AppIcons {

    private static final List<String> ICON_RESOURCES = List.of(
            "/icons/app/app-16.png",
            "/icons/app/app-24.png",
            "/icons/app/app-32.png",
            "/icons/app/app-48.png",
            "/icons/app/app-64.png",
            "/icons/app/app-128.png",
            "/icons/app/app-256.png"
    );

    private static volatile List<Image> cachedWindowIcons;

    private AppIcons() {
    }

    public static List<Image> windowIcons() {
        List<Image> cached = cachedWindowIcons;
        if (cached != null) {
            return cached;
        }
        List<Image> loaded = new ArrayList<>(ICON_RESOURCES.size());
        for (String path : ICON_RESOURCES) {
            try (InputStream in = AppIcons.class.getResourceAsStream(path)) {
                if (in != null) {
                    Image image = new Image(in);
                    if (!image.isError()) {
                        loaded.add(image);
                    }
                }
            } catch (Exception ignored) {
                // Skip unreadable icon size and rely on remaining resolutions.
            }
        }
        List<Image> immutable = List.copyOf(loaded);
        cachedWindowIcons = immutable;
        return immutable;
    }

    public static void applyTo(Stage stage) {
        if (stage == null) {
            return;
        }
        List<Image> icons = windowIcons();
        if (!icons.isEmpty()) {
            stage.getIcons().setAll(icons);
        }
    }

    public static void applyTo(Dialog<?> dialog) {
        if (dialog == null) {
            return;
        }
        if (applyToDialogWindow(dialog)) {
            return;
        }
        dialog.showingProperty().addListener((obs, wasShowing, isShowing) -> {
            if (isShowing) {
                applyToDialogWindow(dialog);
            }
        });
    }

    private static boolean applyToDialogWindow(Dialog<?> dialog) {
        DialogPane pane = dialog.getDialogPane();
        if (pane == null) {
            return false;
        }
        Scene scene = pane.getScene();
        if (scene == null) {
            return false;
        }
        Window window = scene.getWindow();
        if (window instanceof Stage stage) {
            applyTo(stage);
            return true;
        }
        return false;
    }
}
