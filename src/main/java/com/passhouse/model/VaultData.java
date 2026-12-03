package com.passhouse.model;

import java.util.*;

public final class VaultData {

    private final List<PasswordGroup> groups = new ArrayList<>();
    private final List<PasswordEntry> entries = new ArrayList<>();
    private final Map<PasswordEntry.DeduplicationKey, PasswordEntry> indexByKey = new LinkedHashMap<>();

    public VaultData(Collection<PasswordGroup> initialGroups, Collection<PasswordEntry> initialEntries) {
        if (initialGroups == null || initialGroups.isEmpty()) {
            groups.addAll(PasswordGroup.defaultGroups());
        } else {
            Set<String> seenGroupIds = new LinkedHashSet<>();
            for (PasswordGroup group : initialGroups) {
                if (group != null && seenGroupIds.add(group.id())) {
                    groups.add(group);
                }
            }
            if (groups.isEmpty()) {
                groups.addAll(PasswordGroup.defaultGroups());
            }
        }
        String fallbackGroupId = groups.getFirst().id();
        if (initialEntries != null) {
            for (PasswordEntry entry : initialEntries) {
                if (entry == null) {
                    continue;
                }
                PasswordEntry normalized = findGroup(entry.groupId()).isPresent()
                        ? entry
                        : entry.withGroup(fallbackGroupId);
                addEntry(normalized);
            }
        }
    }

    public static VaultData createDefault() {
        return new VaultData(PasswordGroup.defaultGroups(), List.of());
    }

    private static boolean hasTag(PasswordEntry entry, String normalizedTag) {
        for (String tag : entry.tags()) {
            if (tag.toLowerCase(Locale.ROOT).equals(normalizedTag)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesQuery(PasswordEntry entry, String query) {
        if (entry.domain().toLowerCase(Locale.ROOT).contains(query)
                || entry.username().toLowerCase(Locale.ROOT).contains(query)
                || entry.url().toLowerCase(Locale.ROOT).contains(query)
                || entry.note().toLowerCase(Locale.ROOT).contains(query)) {
            return true;
        }
        for (String tag : entry.tags()) {
            if (tag.toLowerCase(Locale.ROOT).contains(query)) {
                return true;
            }
        }
        return false;
    }

    public List<PasswordGroup> groups() {
        return List.copyOf(groups);
    }

    public List<PasswordEntry> entries() {
        return List.copyOf(entries);
    }

    public Optional<PasswordGroup> findGroup(String groupId) {
        for (PasswordGroup group : groups) {
            if (group.id().equals(groupId)) {
                return Optional.of(group);
            }
        }
        return Optional.empty();
    }

    public PasswordGroup addGroup(String name) {
        return addGroup(name, PasswordGroup.DEFAULT_ICON);
    }

    public PasswordGroup addGroup(String name, String icon) {
        PasswordGroup created = PasswordGroup.createCustom(name, icon);
        groups.add(created);
        return created;
    }

    public PasswordGroup renameGroup(String groupId, String newName) {
        for (int i = 0; i < groups.size(); i++) {
            PasswordGroup current = groups.get(i);
            if (current.id().equals(groupId)) {
                PasswordGroup renamed = current.renamed(newName);
                groups.set(i, renamed);
                return renamed;
            }
        }
        throw new IllegalArgumentException("Group not found: " + groupId);
    }

    public PasswordGroup updateGroupIcon(String groupId, String icon) {
        for (int i = 0; i < groups.size(); i++) {
            PasswordGroup current = groups.get(i);
            if (current.id().equals(groupId)) {
                PasswordGroup updated = current.withIcon(icon);
                groups.set(i, updated);
                return updated;
            }
        }
        throw new IllegalArgumentException("Group not found: " + groupId);
    }

    public void deleteGroup(String groupId, boolean deleteEntries) {
        if (groups.size() <= 1) {
            throw new IllegalStateException("Cannot delete the last remaining group");
        }
        int idx = -1;
        for (int i = 0; i < groups.size(); i++) {
            if (groups.get(i).id().equals(groupId)) {
                idx = i;
                break;
            }
        }
        if (idx < 0) {
            return;
        }
        groups.remove(idx);
        String fallbackGroupId = groups.getFirst().id();
        if (deleteEntries) {
            entries.removeIf(e -> e.groupId().equals(groupId));
        } else {
            for (int i = 0; i < entries.size(); i++) {
                PasswordEntry e = entries.get(i);
                if (e.groupId().equals(groupId)) {
                    entries.set(i, e.withGroup(fallbackGroupId));
                }
            }
        }
        rebuildIndex();
    }

    public AddResult addEntry(PasswordEntry entry) {
        String targetGroupId = findGroup(entry.groupId()).isPresent()
                ? entry.groupId()
                : groups.getFirst().id();
        PasswordEntry normalized = targetGroupId.equals(entry.groupId())
                ? entry
                : entry.withGroup(targetGroupId);

        PasswordEntry.DeduplicationKey key = normalized.deduplicationKey();
        PasswordEntry existing = indexByKey.get(key);
        if (existing != null) {
            return new AddResult(false, true, existing);
        }
        entries.add(normalized);
        indexByKey.put(key, normalized);
        return new AddResult(true, false, normalized);
    }

    public UpdateResult updateEntry(String entryId, PasswordEntry updated) {
        int existingIndex = -1;
        for (int i = 0; i < entries.size(); i++) {
            if (entries.get(i).id().equals(entryId)) {
                existingIndex = i;
                break;
            }
        }
        if (existingIndex < 0) {
            AddResult added = addEntry(updated);
            return new UpdateResult(added.added(), added.duplicateRemoved(), added.entry());
        }

        PasswordEntry old = entries.get(existingIndex);
        String targetGroupId = findGroup(updated.groupId()).isPresent()
                ? updated.groupId()
                : old.groupId();
        PasswordEntry candidate = new PasswordEntry(
                old.id(),
                targetGroupId,
                updated.domain(),
                updated.url(),
                updated.username(),
                updated.password(),
                updated.tags(),
                updated.note(),
                old.createdAt(),
                System.currentTimeMillis()
        );

        PasswordEntry.DeduplicationKey newKey = candidate.deduplicationKey();
        PasswordEntry collision = indexByKey.get(newKey);
        if (collision != null && !collision.id().equals(old.id())) {
            // Duplicate (domain, username, password) detected: automatically remove duplicate entry.
            entries.remove(existingIndex);
            rebuildIndex();
            return new UpdateResult(false, true, collision);
        }

        entries.set(existingIndex, candidate);
        rebuildIndex();
        return new UpdateResult(true, false, candidate);
    }

    public void deleteEntry(String entryId) {
        boolean removed = entries.removeIf(e -> e.id().equals(entryId));
        if (removed) {
            rebuildIndex();
        }
    }

    public int deleteEntries(Collection<String> entryIds) {
        if (entryIds == null || entryIds.isEmpty()) {
            return 0;
        }
        Set<String> idsToDelete = entryIds instanceof Set<String> set
                ? set
                : new LinkedHashSet<>(entryIds);
        int before = entries.size();
        entries.removeIf(e -> idsToDelete.contains(e.id()));
        int removedCount = before - entries.size();
        if (removedCount > 0) {
            rebuildIndex();
        }
        return removedCount;
    }

    public int deduplicate() {
        int before = entries.size();
        Map<PasswordEntry.DeduplicationKey, PasswordEntry> seen = new LinkedHashMap<>();
        for (PasswordEntry entry : entries) {
            seen.putIfAbsent(entry.deduplicationKey(), entry);
        }
        entries.clear();
        entries.addAll(seen.values());
        rebuildIndex();
        return before - entries.size();
    }

    public List<PasswordEntry> entriesForGroup(String groupId, String tagFilter, String searchQuery) {
        String normalizedTag = tagFilter == null ? "" : tagFilter.trim().toLowerCase(Locale.ROOT);
        String normalizedQuery = searchQuery == null ? "" : searchQuery.trim().toLowerCase(Locale.ROOT);

        List<PasswordEntry> filtered = new ArrayList<>();
        for (PasswordEntry entry : entries) {
            if (!entry.groupId().equals(groupId)) {
                continue;
            }
            if (!normalizedTag.isEmpty() && !hasTag(entry, normalizedTag)) {
                continue;
            }
            if (!normalizedQuery.isEmpty() && !matchesQuery(entry, normalizedQuery)) {
                continue;
            }
            filtered.add(entry);
        }
        filtered.sort(Comparator
                .comparing(PasswordEntry::domain, String.CASE_INSENSITIVE_ORDER)
                .thenComparing(PasswordEntry::username, String.CASE_INSENSITIVE_ORDER));
        return List.copyOf(filtered);
    }

    public List<String> tagsForGroup(String groupId) {
        Map<String, String> tags = new LinkedHashMap<>();
        for (PasswordEntry entry : entries) {
            if (!entry.groupId().equals(groupId)) {
                continue;
            }
            for (String tag : entry.tags()) {
                tags.putIfAbsent(tag.toLowerCase(Locale.ROOT), tag);
            }
        }
        List<String> sorted = new ArrayList<>(tags.values());
        sorted.sort(String.CASE_INSENSITIVE_ORDER);
        return List.copyOf(sorted);
    }

    public long countForGroup(String groupId) {
        return entries.stream().filter(e -> e.groupId().equals(groupId)).count();
    }

    private void rebuildIndex() {
        indexByKey.clear();
        for (PasswordEntry entry : entries) {
            indexByKey.put(entry.deduplicationKey(), entry);
        }
    }

    public record AddResult(boolean added, boolean duplicateRemoved, PasswordEntry entry) {
    }

    public record UpdateResult(boolean updated, boolean duplicateRemoved, PasswordEntry entry) {
    }
}
