package com.passhouse.ui;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.*;

final class ThemeManagerTest {

    @TempDir
    Path tempDir;

    @Test
    void defaultsToLightAndPersistsToggledTheme() {
        Path prefs = tempDir.resolve("ui.properties");
        ThemeManager manager = new ThemeManager(prefs);
        assertEquals(ThemeManager.Theme.LIGHT, manager.currentTheme());
        assertFalse(manager.isDark());

        AtomicInteger notifications = new AtomicInteger();
        manager.addListener(notifications::incrementAndGet);

        manager.toggle();
        assertEquals(ThemeManager.Theme.DARK, manager.currentTheme());
        assertTrue(manager.isDark());
        assertEquals(1, notifications.get());

        ThemeManager reloaded = new ThemeManager(prefs);
        assertEquals(ThemeManager.Theme.DARK, reloaded.currentTheme());
    }
}
