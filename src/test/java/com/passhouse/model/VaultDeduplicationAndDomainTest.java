package com.passhouse.model;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

final class VaultDeduplicationAndDomainTest {

    @Test
    void extractsNormalizedDomainsAndClassifiesGroups() {
        assertEquals("github.com", DomainNormalizer.extractDomain("https://www.GitHub.com/login?next=/repo"));
        assertEquals("accounts.google.com", DomainNormalizer.extractDomain("https://accounts.google.com/ServiceLogin"));
        assertEquals("192.168.1.6", DomainNormalizer.extractDomain("http://192.168.1.6:50080"));
        assertEquals("localhost", DomainNormalizer.extractDomain("http://localhost:8081"));
        assertEquals("com.example.bank", DomainNormalizer.extractDomain("android://abc123@com.example.bank/"));
        assertEquals("Home Wi-Fi", DomainNormalizer.extractDomain("Home Wi-Fi"));

        assertEquals(PasswordGroup.INTERNET_ID, DomainNormalizer.classifyGroupId("https://github.com"));
        assertEquals(PasswordGroup.LOCAL_ID, DomainNormalizer.classifyGroupId("http://192.168.1.6:50080"));
        assertEquals(PasswordGroup.LOCAL_ID, DomainNormalizer.classifyGroupId("http://localhost:8081"));
        assertEquals(PasswordGroup.PHONE_ID, DomainNormalizer.classifyGroupId("android://hash@com.app/"));
    }

    @Test
    void deduplicatesOnlyWhenDomainUsernameAndPasswordAllMatch() {
        VaultData vault = VaultData.createDefault();

        VaultData.AddResult first = vault.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://www.example.com/login", "alice", "pass1", List.of("web"), ""
        ));
        assertTrue(first.added());
        assertFalse(first.duplicateRemoved());

        // Exact duplicate via different URL path and domain casing -> automatically removed
        VaultData.AddResult duplicate = vault.addEntry(PasswordEntry.create(
                PasswordGroup.LOCAL_ID, "https://EXAMPLE.COM/settings", "alice", "pass1", List.of("dup"), ""
        ));
        assertFalse(duplicate.added());
        assertTrue(duplicate.duplicateRemoved());
        assertEquals(1, vault.entries().size());

        // Different password, same domain and username -> unique, must be kept
        VaultData.AddResult diffPass = vault.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://example.com", "alice", "pass2", List.of(), ""
        ));
        assertTrue(diffPass.added());
        assertEquals(2, vault.entries().size());

        // Different username, same domain and password -> unique, must be kept
        VaultData.AddResult diffUser = vault.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://example.com", "bob", "pass1", List.of(), ""
        ));
        assertTrue(diffUser.added());
        assertEquals(3, vault.entries().size());

        // Different domain, same username and password -> unique, must be kept
        VaultData.AddResult diffDomain = vault.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://other.org", "alice", "pass1", List.of(), ""
        ));
        assertTrue(diffDomain.added());
        assertEquals(4, vault.entries().size());

        // Editing an entry so (domain, username, password) matches an existing entry removes the duplicate
        PasswordEntry toEdit = diffPass.entry();
        PasswordEntry colliding = new PasswordEntry(
                toEdit.id(), toEdit.groupId(), "example.com", "https://example.com",
                "alice", "pass1", List.of(), "", toEdit.createdAt(), System.currentTimeMillis()
        );
        VaultData.UpdateResult updateResult = vault.updateEntry(toEdit.id(), colliding);
        assertFalse(updateResult.updated());
        assertTrue(updateResult.duplicateRemoved());
        assertEquals(3, vault.entries().size());
    }

    @Test
    void filtersByGroupTagAndSearchAndSupportsGroupLifecycle() {
        VaultData vault = VaultData.createDefault();
        PasswordGroup work = vault.addGroup("Work");

        vault.addEntry(PasswordEntry.create(work.id(), "https://gitlab.example.com", "dev", "p1", List.of("Git", "CI"), ""));
        vault.addEntry(PasswordEntry.create(work.id(), "https://jira.example.com", "dev", "p2", List.of("Tickets"), ""));

        assertEquals(List.of("CI", "Git", "Tickets"), vault.tagsForGroup(work.id()));
        assertEquals(1, vault.entriesForGroup(work.id(), "git", "").size());
        assertEquals(1, vault.entriesForGroup(work.id(), "", "jira").size());

        vault.renameGroup(work.id(), "Office");
        assertEquals("Office", vault.findGroup(work.id()).orElseThrow().customName());

        vault.deleteGroup(work.id(), false);
        assertTrue(vault.findGroup(work.id()).isEmpty());
        assertEquals(2, vault.countForGroup(PasswordGroup.INTERNET_ID));
    }

    @Test
    void deletesMultipleEntriesAndRebuildsDeduplicationIndex() {
        VaultData vault = VaultData.createDefault();
        PasswordEntry e1 = vault.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://github.com", "alice", "p1", List.of("dev"), ""
        )).entry();
        PasswordEntry e2 = vault.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://gitlab.com", "alice", "p2", List.of("git"), ""
        )).entry();
        PasswordEntry e3 = vault.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://example.org", "bob", "p3", List.of("keep"), ""
        )).entry();

        assertEquals(0, vault.deleteEntries(null));
        assertEquals(0, vault.deleteEntries(List.of()));
        assertEquals(0, vault.deleteEntries(List.of("missing-id")));

        int removed = vault.deleteEntries(List.of(e1.id(), e2.id(), e1.id(), "missing-id"));
        assertEquals(2, removed);
        assertEquals(1, vault.entries().size());
        assertEquals(e3.id(), vault.entries().getFirst().id());
        assertEquals(List.of("keep"), vault.tagsForGroup(PasswordGroup.INTERNET_ID));

        // Deduplication index must be rebuilt so deleted entries can be added again
        VaultData.AddResult readded = vault.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://github.com", "alice", "p1", List.of("dev"), ""
        ));
        assertTrue(readded.added());
        assertFalse(readded.duplicateRemoved());
        assertEquals(2, vault.entries().size());
    }
}
