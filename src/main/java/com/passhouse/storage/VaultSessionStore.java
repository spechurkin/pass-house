package com.passhouse.storage;

import java.io.*;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;

public final class VaultSessionStore {

    private static final byte[] MAGIC = {'P', 'M', 'S', '1'};
    private static final short VERSION = 1;
    private static final int MAX_OPEN_VAULTS = 64;
    private static final int MAX_SECRET_BYTES = 16_384;
    private final Path sessionFile;
    private final SessionSecretProtector protector;
    private final List<Entry> entries = new ArrayList<>();
    private Path activeVaultPath;

    public VaultSessionStore(Path sessionFile, SessionSecretProtector protector) {
        this.sessionFile = Objects.requireNonNull(sessionFile, "sessionFile must not be null")
                .toAbsolutePath().normalize();
        this.protector = Objects.requireNonNull(protector, "protector must not be null");
        loadFromDisk();
    }

    public static String formatDisplayName(OpenVault target, List<OpenVault> all) {
        String baseName = target.displayName();
        long sameNameCount = all.stream()
                .filter(v -> v.displayName().equalsIgnoreCase(baseName))
                .count();
        if (sameNameCount > 1) {
            Path parent = target.path().getParent();
            Path parentName = parent != null ? parent.getFileName() : null;
            if (parentName != null) {
                return parentName + "/" + baseName;
            }
        }
        return baseName;
    }

    public static Path defaultSessionPath() {
        return VaultStorage.defaultVaultPath().resolveSibling("session.dat");
    }

    public static VaultSessionStore createDefault() {
        Path sessionPath = defaultSessionPath();
        return new VaultSessionStore(sessionPath, SessionSecretProtector.createDefault(sessionPath.getParent()));
    }

    private static Path normalize(Path path) {
        return Objects.requireNonNull(path, "vaultPath must not be null").toAbsolutePath().normalize();
    }

    private static byte[] encodeUtf8(char[] chars) throws CharacterCodingException {
        ByteBuffer buf = StandardCharsets.UTF_8.newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .encode(CharBuffer.wrap(chars));
        byte[] result = new byte[buf.remaining()];
        buf.get(result);
        if (buf.hasArray()) {
            Arrays.fill(buf.array(), (byte) 0);
        }
        return result;
    }

    private static char[] decodeUtf8(byte[] bytes) throws CharacterCodingException {
        CharBuffer buf = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes));
        char[] result = new char[buf.remaining()];
        buf.get(result);
        if (buf.hasArray()) {
            Arrays.fill(buf.array(), '\0');
        }
        return result;
    }

    public synchronized List<OpenVault> openVaults() {
        List<OpenVault> snapshot = new ArrayList<>(entries.size());
        for (Entry entry : entries) {
            snapshot.add(new OpenVault(entry.path, entry.isUnlocked()));
        }
        return List.copyOf(snapshot);
    }

    public synchronized Optional<Path> activeVaultPath() {
        if (activeVaultPath != null) {
            return Optional.of(activeVaultPath);
        }
        return entries.isEmpty() ? Optional.empty() : Optional.of(entries.getFirst().path);
    }

    public synchronized boolean isUnlocked(Path vaultPath) {
        Entry entry = findEntry(normalize(vaultPath));
        return entry != null && entry.isUnlocked();
    }

    public synchronized Optional<char[]> restorePassword(Path vaultPath) {
        Entry entry = findEntry(normalize(vaultPath));
        if (entry == null || !entry.isUnlocked()) {
            return Optional.empty();
        }
        byte[] plaintext = null;
        try {
            plaintext = protector.unprotect(entry.protectedSecret);
            return Optional.of(decodeUtf8(plaintext));
        } catch (IOException e) {
            return Optional.empty();
        } finally {
            if (plaintext != null) {
                Arrays.fill(plaintext, (byte) 0);
            }
        }
    }

    public synchronized void rememberUnlocked(Path vaultPath, char[] masterPassword) {
        Path normalized = normalize(vaultPath);
        byte[] encoded = null;
        byte[] protectedBytes = null;
        try {
            encoded = encodeUtf8(masterPassword);
            protectedBytes = protector.protect(encoded);
        } catch (IOException e) {
            // If OS credential protection fails, keep vault remembered but locked rather than storing plaintext.
        } finally {
            if (encoded != null) {
                Arrays.fill(encoded, (byte) 0);
            }
        }

        Entry entry = findEntry(normalized);
        if (entry == null) {
            if (entries.size() >= MAX_OPEN_VAULTS) {
                Entry evicted = entries.removeFirst();
                evicted.wipeSecret();
            }
            entry = new Entry(normalized, protectedBytes == null, protectedBytes);
            entries.add(entry);
        } else {
            entry.wipeSecret();
            entry.locked = protectedBytes == null;
            entry.protectedSecret = protectedBytes;
        }
        activeVaultPath = normalized;
        persistQuietly(false);
    }

    public synchronized void setActiveVault(Path vaultPath) {
        Path normalized = normalize(vaultPath);
        if (findEntry(normalized) != null) {
            activeVaultPath = normalized;
            persistQuietly(false);
        }
    }

    public synchronized void lockVault(Path vaultPath) {
        Path normalized = normalize(vaultPath);
        Entry entry = findEntry(normalized);
        if (entry != null) {
            entry.locked = true;
            entry.wipeSecret();
            persistQuietly(true);
        }
    }

    public synchronized void lockAll() {
        for (Entry entry : entries) {
            entry.locked = true;
            entry.wipeSecret();
        }
        persistQuietly(true);
    }

    public synchronized void clearCorruptedSecret(Path vaultPath) {
        Path normalized = normalize(vaultPath);
        Entry entry = findEntry(normalized);
        if (entry != null) {
            entry.locked = true;
            entry.wipeSecret();
            persistQuietly(true);
        }
    }

    public synchronized Optional<Path> closeVault(Path vaultPath) {
        Path normalized = normalize(vaultPath);
        int idx = indexOf(normalized);
        if (idx >= 0) {
            Entry removed = entries.remove(idx);
            removed.wipeSecret();
            if (normalized.equals(activeVaultPath)) {
                if (entries.isEmpty()) {
                    activeVaultPath = null;
                } else {
                    int nextIdx = Math.min(idx, entries.size() - 1);
                    activeVaultPath = entries.get(nextIdx).path;
                }
            }
            persistQuietly(true);
        }
        return activeVaultPath();
    }

    private Entry findEntry(Path normalized) {
        int idx = indexOf(normalized);
        return idx >= 0 ? entries.get(idx) : null;
    }

    private int indexOf(Path normalized) {
        for (int i = 0; i < entries.size(); i++) {
            if (entries.get(i).path.equals(normalized)) {
                return i;
            }
        }
        return -1;
    }

    private void loadFromDisk() {
        if (!Files.isRegularFile(sessionFile)) {
            return;
        }
        try {
            byte[] data = Files.readAllBytes(sessionFile);
            try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data))) {
                byte[] magic = in.readNBytes(MAGIC.length);
                if (!Arrays.equals(MAGIC, magic)) {
                    return;
                }
                short version = in.readShort();
                if (version != VERSION) {
                    return;
                }
                String activeStr = in.readUTF();
                int count = in.readInt();
                if (count < 0 || count > MAX_OPEN_VAULTS) {
                    return;
                }
                List<Entry> loaded = new ArrayList<>(count);
                for (int i = 0; i < count; i++) {
                    String pathStr = in.readUTF();
                    boolean locked = in.readBoolean();
                    int secretLen = in.readInt();
                    if (secretLen < 0 || secretLen > MAX_SECRET_BYTES) {
                        return;
                    }
                    byte[] secret = null;
                    if (secretLen > 0) {
                        secret = in.readNBytes(secretLen);
                        if (secret.length != secretLen) {
                            return;
                        }
                    }
                    if (pathStr.isBlank()) {
                        continue;
                    }
                    Path normalized = Path.of(pathStr).toAbsolutePath().normalize();
                    if (loaded.stream().noneMatch(e -> e.path.equals(normalized))) {
                        loaded.add(new Entry(normalized, locked || secret == null, locked ? null : secret));
                    }
                }
                entries.clear();
                entries.addAll(loaded);
                if (!activeStr.isBlank()) {
                    Path candidate = Path.of(activeStr).toAbsolutePath().normalize();
                    activeVaultPath = findEntry(candidate) != null ? candidate : null;
                } else {
                    activeVaultPath = null;
                }
            }
        } catch (Exception ignored) {
            // Corrupted or unreadable session state degrades safely to empty session.
            entries.clear();
            activeVaultPath = null;
        }
    }

    private void persistQuietly(boolean deleteOnError) {
        try {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            try (DataOutputStream out = new DataOutputStream(baos)) {
                out.write(MAGIC);
                out.writeShort(VERSION);
                out.writeUTF(activeVaultPath != null ? activeVaultPath.toString() : "");
                out.writeInt(entries.size());
                for (Entry entry : entries) {
                    out.writeUTF(entry.path.toString());
                    boolean unlocked = entry.isUnlocked();
                    out.writeBoolean(!unlocked);
                    if (unlocked) {
                        out.writeInt(entry.protectedSecret.length);
                        out.write(entry.protectedSecret);
                    } else {
                        out.writeInt(0);
                    }
                }
            }
            VaultStorage.writeAtomically(sessionFile, baos.toByteArray());
        } catch (IOException e) {
            if (deleteOnError) {
                try {
                    Files.deleteIfExists(sessionFile);
                } catch (IOException ignored) {
                    // Best effort cleanup when erasing locked credentials.
                }
            }
        }
    }

    public record OpenVault(Path path, boolean unlocked) {
        public String displayName() {
            Path fileName = path.getFileName();
            return fileName != null ? fileName.toString() : path.toString();
        }
    }

    private static final class Entry {
        final Path path;
        boolean locked;
        byte[] protectedSecret;

        Entry(Path path, boolean locked, byte[] protectedSecret) {
            this.path = path;
            this.locked = locked;
            this.protectedSecret = protectedSecret;
        }

        boolean isUnlocked() {
            return !locked && protectedSecret != null && protectedSecret.length > 0;
        }

        void wipeSecret() {
            if (protectedSecret != null) {
                Arrays.fill(protectedSecret, (byte) 0);
                protectedSecret = null;
            }
        }
    }
}
