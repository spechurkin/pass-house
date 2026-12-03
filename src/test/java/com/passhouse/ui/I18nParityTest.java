package com.passhouse.ui;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.HashSet;
import java.util.Locale;
import java.util.ResourceBundle;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

final class I18nParityTest {

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{\\d+\\}");

    @TempDir
    Path tempDir;

    private static Set<String> extractPlaceholders(String text) {
        Set<String> result = new HashSet<>();
        Matcher matcher = PLACEHOLDER.matcher(text);
        while (matcher.find()) {
            result.add(matcher.group());
        }
        return result;
    }

    @Test
    void englishAndRussianBundlesHaveMatchingKeysAndPlaceholders() {
        ResourceBundle en = ResourceBundle.getBundle("i18n.messages", Locale.ROOT);
        ResourceBundle ru = ResourceBundle.getBundle("i18n.messages", Locale.forLanguageTag("ru"));

        assertEquals(en.keySet(), ru.keySet(), "EN and RU i18n bundles must have identical keys");

        for (String key : en.keySet()) {
            String enVal = en.getString(key);
            String ruVal = ru.getString(key);
            assertFalse(enVal.isBlank(), "Blank EN value for key: " + key);
            assertFalse(ruVal.isBlank(), "Blank RU value for key: " + key);
            assertEquals(
                    extractPlaceholders(enVal),
                    extractPlaceholders(ruVal),
                    "Placeholder mismatch for key: " + key
            );
        }
    }

    @Test
    void persistsLocaleAlongsideThemePreferences() {
        Path prefs = tempDir.resolve("ui.properties");
        ThemeManager themeManager = new ThemeManager(prefs);
        I18n i18n = new I18n(prefs);

        themeManager.setTheme(ThemeManager.Theme.DARK);
        i18n.setLocale(Locale.ENGLISH);
        i18n.setLocale(Locale.forLanguageTag("ru"));

        I18n reloadedI18n = new I18n(prefs);
        ThemeManager reloadedTheme = new ThemeManager(prefs);
        assertEquals(Locale.forLanguageTag("ru"), reloadedI18n.locale());
        assertEquals(ThemeManager.Theme.DARK, reloadedTheme.currentTheme());

        reloadedI18n.setLocale(Locale.ENGLISH);
        assertEquals(Locale.ENGLISH, new I18n(prefs).locale());
        assertEquals(ThemeManager.Theme.DARK, new ThemeManager(prefs).currentTheme());
    }
}
