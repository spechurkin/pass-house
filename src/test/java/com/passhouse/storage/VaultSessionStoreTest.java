package com.passhouse.storage;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;

final class VaultSessionStoreTest {

    @TempDir
    Path tempDir;

    @Test
    void remembersMultipleOpenVaultsAndRestoresPasswordsAcrossRestart() throws Exception {
        Path sessionFile = tempDir.resolve("session.dat");
        SessionSecretProtector protector = SessionSecretProtector.createDefault(tempDir);
        Path vaultA = tempDir.resolve("personal.phdb");
        Path vaultB = tempDir.resolve("work.phdb");

        VaultSessionStore store = new VaultSessionStore(sessionFile, protector);
        store.rememberUnlocked(vaultA, "Secret-Пароль-1!".toCharArray());
        store.rememberUnlocked(vaultB, "WorkMaster#2026".toCharArray());

        // Plaintext passwords must never be written directly to session.dat.
        String rawSession = new String(Files.readAllBytes(sessionFile), StandardCharsets.ISO_8859_1);
        assertFalse(rawSession.contains("WorkMaster#2026"));

        // Simulate fresh application restart reading the same session file.
        VaultSessionStore reloaded = new VaultSessionStore(sessionFile, protector);
        assertEquals(2, reloaded.openVaults().size());
        assertEquals(vaultA.toAbsolutePath().normalize(), reloaded.openVaults().get(0).path());
        assertEquals(vaultB.toAbsolutePath().normalize(), reloaded.openVaults().get(1).path());
        assertEquals(Optional.of(vaultB.toAbsolutePath().normalize()), reloaded.activeVaultPath());
        assertTrue(reloaded.isUnlocked(vaultA));
        assertTrue(reloaded.isUnlocked(vaultB));

        assertArrayEquals("Secret-Пароль-1!".toCharArray(), reloaded.restorePassword(vaultA).orElseThrow());
        assertArrayEquals("WorkMaster#2026".toCharArray(), reloaded.restorePassword(vaultB).orElseThrow());
    }

    @Test
    void explicitLockErasesSecretOnDiskWhilePreservingOtherUnlockedVaults() {
        Path sessionFile = tempDir.resolve("session-lock.dat");
        SessionSecretProtector protector = SessionSecretProtector.createDefault(tempDir);
        Path vaultA = tempDir.resolve("a.phdb");
        Path vaultB = tempDir.resolve("b.phdb");

        VaultSessionStore store = new VaultSessionStore(sessionFile, protector);
        store.rememberUnlocked(vaultA, "pass-a".toCharArray());
        store.rememberUnlocked(vaultB, "pass-b".toCharArray());
        // Active is vaultB; explicitly lock vaultA in background.
        store.lockVault(vaultA);

        VaultSessionStore reloaded = new VaultSessionStore(sessionFile, protector);
        assertEquals(Optional.of(vaultB.toAbsolutePath().normalize()), reloaded.activeVaultPath());
        assertFalse(reloaded.isUnlocked(vaultA));
        assertTrue(reloaded.restorePassword(vaultA).isEmpty());
        assertTrue(reloaded.isUnlocked(vaultB));
        assertArrayEquals("pass-b".toCharArray(), reloaded.restorePassword(vaultB).orElseThrow());

        reloaded.lockAll();
        VaultSessionStore afterLockAll = new VaultSessionStore(sessionFile, protector);
        assertEquals(2, afterLockAll.openVaults().size());
        assertFalse(afterLockAll.isUnlocked(vaultA));
        assertFalse(afterLockAll.isUnlocked(vaultB));
        assertTrue(afterLockAll.restorePassword(vaultB).isEmpty());
    }

    @Test
    void closeVaultRemovesEntryErasesSecretAndUpdatesActiveVault() {
        Path sessionFile = tempDir.resolve("session-close.dat");
        SessionSecretProtector protector = SessionSecretProtector.createDefault(tempDir);
        Path vaultA = tempDir.resolve("a.phdb");
        Path vaultB = tempDir.resolve("b.phdb");

        VaultSessionStore store = new VaultSessionStore(sessionFile, protector);
        store.rememberUnlocked(vaultA, "pass-a".toCharArray());
        store.rememberUnlocked(vaultB, "pass-b".toCharArray());

        Optional<Path> next = store.closeVault(vaultB);
        assertEquals(Optional.of(vaultA.toAbsolutePath().normalize()), next);

        VaultSessionStore reloaded = new VaultSessionStore(sessionFile, protector);
        assertEquals(1, reloaded.openVaults().size());
        assertEquals(vaultA.toAbsolutePath().normalize(), reloaded.openVaults().getFirst().path());
        assertTrue(reloaded.restorePassword(vaultB).isEmpty());

        assertTrue(reloaded.closeVault(vaultA).isEmpty());
        VaultSessionStore empty = new VaultSessionStore(sessionFile, protector);
        assertTrue(empty.openVaults().isEmpty());
        assertTrue(empty.activeVaultPath().isEmpty());
    }

    @Test
    void corruptedSessionFileDegradesSafelyToEmptySession() throws Exception {
        Path sessionFile = tempDir.resolve("corrupted.dat");
        Files.write(sessionFile, new byte[]{1, 2, 3, 4, 5, 6});

        VaultSessionStore store = new VaultSessionStore(sessionFile, SessionSecretProtector.createDefault(tempDir));
        assertTrue(store.openVaults().isEmpty());
        assertTrue(store.activeVaultPath().isEmpty());
    }

    @Test
    void defaultProtectorAndLocalKeyProtectorRejectTamperedData() throws Exception {
        byte[] secret = "top-secret-master-key".getBytes(StandardCharsets.UTF_8);

        SessionSecretProtector defaultProtector = SessionSecretProtector.createDefault(tempDir);
        byte[] protectedDefault = defaultProtector.protect(secret);
        assertArrayEquals(secret, defaultProtector.unprotect(protectedDefault));
        byte[] tamperedDefault = protectedDefault.clone();
        tamperedDefault[tamperedDefault.length - 1] ^= 0x5A;
        assertThrows(IOException.class, () -> defaultProtector.unprotect(tamperedDefault));

        SessionSecretProtector localProtector = new SessionSecretProtector.LocalKeyFileProtector(
                tempDir.resolve("local.key")
        );
        byte[] protectedLocal = localProtector.protect(secret);
        assertArrayEquals(secret, localProtector.unprotect(protectedLocal));
        byte[] tamperedLocal = protectedLocal.clone();
        tamperedLocal[tamperedLocal.length - 1] ^= 0x5A;
        assertThrows(IOException.class, () -> localProtector.unprotect(tamperedLocal));
    }

    @Test
    void formatDisplayNameDisambiguatesCollidingFileNames() {
        VaultSessionStore.OpenVault work = new VaultSessionStore.OpenVault(tempDir.resolve("work/vault.phdb"), true);
        VaultSessionStore.OpenVault home = new VaultSessionStore.OpenVault(tempDir.resolve("home/vault.phdb"), false);
        VaultSessionStore.OpenVault other = new VaultSessionStore.OpenVault(tempDir.resolve("archive.phdb"), true);
        List<VaultSessionStore.OpenVault> all = List.of(work, home, other);

        assertEquals("work/vault.phdb", VaultSessionStore.formatDisplayName(work, all));
        assertEquals("home/vault.phdb", VaultSessionStore.formatDisplayName(home, all));
        assertEquals("archive.phdb", VaultSessionStore.formatDisplayName(other, all));
    }
}
