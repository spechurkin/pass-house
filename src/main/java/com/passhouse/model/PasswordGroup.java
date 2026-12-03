package com.passhouse.model;

import java.util.List;
import java.util.Objects;
import java.util.UUID;

public record PasswordGroup(String id, String customName, boolean builtin, String icon) {

    public static final String INTERNET_ID = "internet";
    public static final String LOCAL_ID = "local";
    public static final String PHONE_ID = "phone";

    public static final String DEFAULT_ICON = "folder";

    public PasswordGroup(String id, String customName, boolean builtin) {
        this(id, customName, builtin, defaultIconFor(id));
    }

    public PasswordGroup {
        Objects.requireNonNull(id, "id must not be null");
        if (id.isBlank()) {
            throw new IllegalArgumentException("Group id must not be blank");
        }
        customName = customName == null ? "" : customName.trim();
        if (!builtin && customName.isEmpty()) {
            throw new IllegalArgumentException("Custom group name must not be blank");
        }
        icon = (icon == null || icon.isBlank()) ? defaultIconFor(id) : icon.trim();
    }

    public static String defaultIconFor(String groupId) {
        if (groupId == null) {
            return DEFAULT_ICON;
        }
        return switch (groupId) {
            case INTERNET_ID -> "globe";
            case LOCAL_ID -> "server";
            case PHONE_ID -> "smartphone";
            default -> DEFAULT_ICON;
        };
    }

    public static List<PasswordGroup> defaultGroups() {
        return List.of(
                new PasswordGroup(INTERNET_ID, "", true, "globe"),
                new PasswordGroup(LOCAL_ID, "", true, "server"),
                new PasswordGroup(PHONE_ID, "", true, "smartphone")
        );
    }

    public static PasswordGroup createCustom(String name) {
        return createCustom(name, DEFAULT_ICON);
    }

    public static PasswordGroup createCustom(String name, String icon) {
        return new PasswordGroup(UUID.randomUUID().toString(), name, false, icon);
    }

    public PasswordGroup renamed(String newName) {
        String trimmed = newName == null ? "" : newName.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Group name must not be blank");
        }
        return new PasswordGroup(id, trimmed, builtin, icon);
    }

    public PasswordGroup withIcon(String newIcon) {
        return new PasswordGroup(id, customName, builtin, newIcon);
    }
}
