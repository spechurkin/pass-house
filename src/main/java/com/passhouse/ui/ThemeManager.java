package com.passhouse.ui;

import com.passhouse.storage.VaultStorage;
import javafx.scene.Parent;
import javafx.scene.control.ContextMenu;
import javafx.scene.control.Dialog;
import javafx.scene.control.DialogPane;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.concurrent.CopyOnWriteArrayList;

public final class ThemeManager {

    private static final String PREFS_KEY_THEME = "theme";
    private static final String STYLESHEET_RESOURCE = "/styles/app.css";
    private final Path prefsPath;
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();
    private Theme currentTheme;

    public ThemeManager() {
        this(defaultPrefsPath());
    }

    public ThemeManager(Path prefsPath) {
        this.prefsPath = prefsPath.toAbsolutePath().normalize();
        this.currentTheme = loadSavedTheme();
    }

    public static Path defaultPrefsPath() {
        return VaultStorage.defaultVaultPath().resolveSibling("ui.properties");
    }

    public Theme currentTheme() {
        return currentTheme;
    }

    public boolean isDark() {
        return currentTheme == Theme.DARK;
    }

    public void toggle() {
        setTheme(currentTheme == Theme.DARK ? Theme.LIGHT : Theme.DARK);
    }

    public void setTheme(Theme theme) {
        if (theme == null || theme == this.currentTheme) {
            return;
        }
        this.currentTheme = theme;
        saveTheme(theme);
        for (Runnable listener : listeners) {
            listener.run();
        }
    }

    public void addListener(Runnable listener) {
        listeners.add(listener);
    }

    public void removeListener(Runnable listener) {
        listeners.remove(listener);
    }

    public void applyTo(Parent root) {
        if (root == null) {
            return;
        }
        root.getStyleClass().removeAll(Theme.LIGHT.styleClass(), Theme.DARK.styleClass());
        root.getStyleClass().add(currentTheme.styleClass());
    }

    public void applyToContextMenu(ContextMenu menu) {
        if (menu == null) {
            return;
        }
        menu.setOnShowing(e -> {
            if (menu.getScene() != null && menu.getScene().getRoot() != null) {
                applyTo(menu.getScene().getRoot());
            }
        });
    }

    public void applyToDialog(Dialog<?> dialog) {
        if (dialog == null) {
            return;
        }
        DialogPane pane = dialog.getDialogPane();
        if (pane == null) {
            return;
        }
        URL stylesheet = ThemeManager.class.getResource(STYLESHEET_RESOURCE);
        if (stylesheet != null) {
            String url = stylesheet.toExternalForm();
            if (!pane.getStylesheets().contains(url)) {
                pane.getStylesheets().add(url);
            }
        }
        pane.getStyleClass().add("pm-dialog");
        applyTo(pane);
        AppIcons.applyTo(dialog);
    }

    private Theme loadSavedTheme() {
        if (!Files.isRegularFile(prefsPath)) {
            return Theme.LIGHT;
        }
        Properties props = new Properties();
        try (InputStream in = Files.newInputStream(prefsPath)) {
            props.load(in);
            String val = props.getProperty(PREFS_KEY_THEME, "light").trim().toLowerCase(Locale.ROOT);
            return "dark".equals(val) ? Theme.DARK : Theme.LIGHT;
        } catch (IOException e) {
            return Theme.LIGHT;
        }
    }

    private void saveTheme(Theme theme) {
        Properties props = new Properties();
        if (Files.isRegularFile(prefsPath)) {
            try (InputStream in = Files.newInputStream(prefsPath)) {
                props.load(in);
            } catch (IOException ignored) {
                // Overwrite unreadable preference file safely.
            }
        }
        props.setProperty(PREFS_KEY_THEME, theme == Theme.DARK ? "dark" : "light");
        try {
            Path parent = prefsPath.getParent();
            if (parent != null) {
                Files.createDirectories(parent);
            }
            try (OutputStream out = Files.newOutputStream(prefsPath)) {
                props.store(out, "PassHouse UI Preferences");
            }
        } catch (IOException ignored) {
            // Non-fatal UI preference persistence failure.
        }
    }

    public enum Theme {
        LIGHT("theme-light"),
        DARK("theme-dark");

        private final String styleClass;

        Theme(String styleClass) {
            this.styleClass = styleClass;
        }

        public String styleClass() {
            return styleClass;
        }
    }
}
