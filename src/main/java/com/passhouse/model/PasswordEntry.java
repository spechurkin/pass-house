package com.passhouse.model;

import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.UUID;

public record PasswordEntry(
        String id,
        String groupId,
        String domain,
        String url,
        String username,
        String password,
        List<String> tags,
        String note,
        long createdAt,
        long updatedAt
) {

    public PasswordEntry {
        Objects.requireNonNull(id, "id must not be null");
        Objects.requireNonNull(groupId, "groupId must not be null");
        url = url == null ? "" : url.trim();
        String resolvedDomain = (domain == null || domain.isBlank())
                ? DomainNormalizer.extractDomain(url)
                : DomainNormalizer.extractDomain(domain);
        if (resolvedDomain.isBlank()) {
            throw new IllegalArgumentException("Domain must not be blank");
        }
        domain = resolvedDomain;
        username = username == null ? "" : username.trim();
        password = password == null ? "" : password;
        if (password.isEmpty()) {
            throw new IllegalArgumentException("Password must not be empty");
        }
        tags = DomainNormalizer.normalizeTags(tags);
        note = note == null ? "" : note.trim();
        long now = System.currentTimeMillis();
        if (createdAt <= 0) {
            createdAt = now;
        }
        if (updatedAt <= 0) {
            updatedAt = createdAt;
        }
    }

    public static PasswordEntry create(
            String groupId,
            String urlOrDomain,
            String username,
            String password,
            List<String> tags,
            String note
    ) {
        long now = System.currentTimeMillis();
        String trimmedUrl = urlOrDomain == null ? "" : urlOrDomain.trim();
        String domain = DomainNormalizer.extractDomain(trimmedUrl);
        return new PasswordEntry(
                UUID.randomUUID().toString(),
                groupId,
                domain,
                trimmedUrl,
                username,
                password,
                tags,
                note,
                now,
                now
        );
    }

    public DeduplicationKey deduplicationKey() {
        return new DeduplicationKey(domain.toLowerCase(Locale.ROOT), username, password);
    }

    public PasswordEntry withGroup(String newGroupId) {
        return new PasswordEntry(
                id,
                newGroupId,
                domain,
                url,
                username,
                password,
                tags,
                note,
                createdAt,
                System.currentTimeMillis()
        );
    }

    public record DeduplicationKey(String normalizedDomain, String username, String password) {
    }
}
