package com.passhouse.ui;

import com.passhouse.model.PasswordGroup;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.text.MessageFormat;
import java.util.*;
import java.util.concurrent.CopyOnWriteArrayList;

public final class I18n {

    private static final String BUNDLE_BASE = "i18n.messages";
    private static final String PREFS_KEY_LANGUAGE = "language";
    private static final Locale EN = Locale.ENGLISH;
    private static final Locale RU = Locale.forLanguageTag("ru");
    private static final List<Locale> SUPPORTED_LOCALES = List.of(EN, RU);

    private final Path prefsPath;
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();
    private Locale locale;
    private ResourceBundle bundle;

    public I18n() {
        this(null);
    }

    public I18n(Path prefsPath) {
        this.prefsPath = prefsPath != null ? prefsPath.toAbsolutePath().normalize() : null;
        this.locale = loadInitialLocale();
        this.bundle = loadBundle(this.locale);
    }

    public static String nativeDisplayName(Locale target) {
        Locale resolved = resolveLocale(target);
        String name = resolved.getDisplayLanguage(resolved);
        if (name.isBlank()) {
            return resolved.toLanguageTag();
        }
        int firstCp = name.codePointAt(0);
        int secondIdx = Character.charCount(firstCp);
        return new StringBuilder(name.length())
                .appendCodePoint(Character.toTitleCase(firstCp))
                .append(name, secondIdx, name.length())
                .toString();
    }

    private static Locale resolveLocale(Locale candidate) {
        if (candidate != null) {
            String lang = candidate.getLanguage();
            for (Locale supported : SUPPORTED_LOCALES) {
                if (supported.getLanguage().equalsIgnoreCase(lang)) {
                    return supported;
                }
            }
        }
        return EN;
    }

    private static ResourceBundle loadBundle(Locale target) {
        if (EN.equals(target)) {
            return ResourceBundle.getBundle(BUNDLE_BASE, Locale.ROOT);
        }
        return ResourceBundle.getBundle(BUNDLE_BASE, target);
    }

    public Locale locale() {
        return locale;
    }

    public List<Locale> supportedLocales() {
        return SUPPORTED_LOCALES;
    }

    public void toggleLocale() {
        int currentIdx = SUPPORTED_LOCALES.indexOf(locale);
        Locale next = SUPPORTED_LOCALES.get((currentIdx + 1) % SUPPORTED_LOCALES.size());
        setLocale(next);
    }

    public void setLocale(Locale newLocale) {
        Locale resolved = resolveLocale(newLocale);
        if (resolved.equals(this.locale)) {
            return;
        }
        this.locale = resolved;
        this.bundle = loadBundle(resolved);
        saveLocale(resolved);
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

    public String get(String key, Object... args) {
        String pattern;
        try {
            pattern = bundle.getString(key);
        } catch (MissingResourceException e) {
            pattern = key;
        }
        if (args == null || args.length == 0) {
            return pattern;
        }
        return new MessageFormat(pattern, locale).format(args);
    }

    public String groupDisplayName(PasswordGroup group) {
        if (!group.customName().isBlank()) {
            return group.customName();
        }
        return switch (group.id()) {
            case PasswordGroup.INTERNET_ID -> get("groups.default.internet");
            case PasswordGroup.LOCAL_ID -> get("groups.default.local");
            case PasswordGroup.PHONE_ID -> get("groups.default.phone");
            default -> group.id();
        };
    }

    private Locale loadInitialLocale() {
        if (prefsPath != null && Files.isRegularFile(prefsPath)) {
            Properties props = new Properties();
            try (InputStream in = Files.newInputStream(prefsPath)) {
                props.load(in);
                String saved = props.getProperty(PREFS_KEY_LANGUAGE);
                if (saved != null && !saved.isBlank()) {
                    return resolveLocale(Locale.forLanguageTag(saved.trim()));
                }
            } catch (IOException ignored) {
                // Fall back to system locale if preference file is unreadable.
            }
        }
        return resolveLocale(Locale.getDefault());
    }

    private void saveLocale(Locale target) {
        if (prefsPath == null) {
            return;
        }
        Properties props = new Properties();
        if (Files.isRegularFile(prefsPath)) {
            try (InputStream in = Files.newInputStream(prefsPath)) {
                props.load(in);
            } catch (IOException ignored) {
                // Overwrite unreadable preference file safely.
            }
        }
        props.setProperty(PREFS_KEY_LANGUAGE, target.toLanguageTag());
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
}
