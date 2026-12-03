package com.passhouse.storage;

import com.passhouse.crypto.CipherRegistry;
import com.passhouse.crypto.EncryptedPayload;
import com.passhouse.crypto.VaultCipher;
import com.passhouse.crypto.VaultCryptoException;
import com.passhouse.model.VaultData;

import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Arrays;
import java.util.Objects;

public final class VaultStorage {

    private static final byte[] MAGIC = {'P', 'M', 'V', '1'};
    private static final short ENVELOPE_VERSION = 1;
    private static final int MAX_ALGORITHM_ID_BYTES = 128;
    private static final int MAX_PARAMS_BYTES = 65_536;
    private static final int MAX_CIPHERTEXT_BYTES = 128 * 1024 * 1024;

    private final CipherRegistry cipherRegistry;

    public VaultStorage(CipherRegistry cipherRegistry) {
        this.cipherRegistry = Objects.requireNonNull(cipherRegistry, "cipherRegistry must not be null");
    }

    public static Path defaultVaultPath() {
        return Path.of(System.getProperty("user.home"), ".password-manager", "vault.phdb");
    }

    private static byte[] buildHeaderBytes(String algorithmId) throws IOException {
        byte[] algBytes = algorithmId.getBytes(StandardCharsets.UTF_8);
        if (algBytes.length == 0 || algBytes.length > MAX_ALGORITHM_ID_BYTES) {
            throw new IOException("Invalid algorithm ID length: " + algBytes.length);
        }
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.write(MAGIC);
            out.writeShort(ENVELOPE_VERSION);
            out.writeInt(algBytes.length);
            out.write(algBytes);
        }
        return baos.toByteArray();
    }

    private static byte[] serializeEnvelope(byte[] headerBytes, EncryptedPayload encrypted) throws IOException {
        ByteArrayOutputStream baos = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(baos)) {
            out.write(headerBytes);
            byte[] params = encrypted.params();
            out.writeInt(params.length);
            out.write(params);
            byte[] ciphertext = encrypted.ciphertext();
            out.writeInt(ciphertext.length);
            out.write(ciphertext);
        }
        return baos.toByteArray();
    }

    private static Envelope parseEnvelope(byte[] fileBytes) throws IOException, VaultCryptoException {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(fileBytes))) {
            byte[] magic = in.readNBytes(MAGIC.length);
            if (!Arrays.equals(MAGIC, magic)) {
                throw new VaultCryptoException(
                        VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED,
                        "File is not a valid password manager vault"
                );
            }
            short version = in.readShort();
            if (version != ENVELOPE_VERSION) {
                throw new VaultCryptoException(
                        VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED,
                        "Unsupported vault envelope version: " + version
                );
            }
            int algLen = in.readInt();
            if (algLen <= 0 || algLen > MAX_ALGORITHM_ID_BYTES) {
                throw new VaultCryptoException(
                        VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED,
                        "Corrupted algorithm header"
                );
            }
            byte[] algBytes = in.readNBytes(algLen);
            if (algBytes.length != algLen) {
                throw new VaultCryptoException(
                        VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED,
                        "Truncated vault header"
                );
            }
            String algorithmId = new String(algBytes, StandardCharsets.UTF_8);
            byte[] headerBytes = buildHeaderBytes(algorithmId);

            int paramsLen = in.readInt();
            if (paramsLen < 0 || paramsLen > MAX_PARAMS_BYTES) {
                throw new VaultCryptoException(
                        VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED,
                        "Corrupted cipher parameters"
                );
            }
            byte[] params = in.readNBytes(paramsLen);
            if (params.length != paramsLen) {
                throw new VaultCryptoException(
                        VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED,
                        "Truncated cipher parameters"
                );
            }

            int cipherLen = in.readInt();
            if (cipherLen <= 0 || cipherLen > MAX_CIPHERTEXT_BYTES) {
                throw new VaultCryptoException(
                        VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED,
                        "Corrupted ciphertext block"
                );
            }
            byte[] ciphertext = in.readNBytes(cipherLen);
            if (ciphertext.length != cipherLen) {
                throw new VaultCryptoException(
                        VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED,
                        "Truncated ciphertext block"
                );
            }

            return new Envelope(headerBytes, new EncryptedPayload(algorithmId, params, ciphertext));
        }
    }

    static void writeAtomically(Path target, byte[] data) throws IOException {
        Path parent = target.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }
        assert parent != null;
        Path temp = Files.createTempFile(parent, "vault-", ".tmp");
        try {
            Files.write(temp, data);
            try {
                Files.setPosixFilePermissions(temp, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException ignored) {
                // Non-POSIX filesystems (e.g., Windows NTFS) rely on user profile ACLs.
            }
            try {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } catch (IOException e) {
            Files.deleteIfExists(temp);
            throw e;
        }
    }

    public CipherRegistry cipherRegistry() {
        return cipherRegistry;
    }

    public void save(Path vaultPath, VaultData vault, char[] masterPassword)
            throws IOException, VaultCryptoException {
        save(vaultPath, vault, masterPassword, cipherRegistry.defaultCipher().algorithmId());
    }

    public void save(Path vaultPath, VaultData vault, char[] masterPassword, String algorithmId)
            throws IOException, VaultCryptoException {
        VaultCipher cipher = cipherRegistry.require(algorithmId);
        byte[] plaintext = VaultCodec.encode(vault);
        byte[] headerBytes = buildHeaderBytes(cipher.algorithmId());

        try {
            EncryptedPayload encrypted = cipher.encrypt(plaintext, masterPassword, headerBytes);
            byte[] fileBytes = serializeEnvelope(headerBytes, encrypted);
            writeAtomically(vaultPath, fileBytes);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    public LoadedVault load(Path vaultPath, char[] masterPassword) throws IOException, VaultCryptoException {
        byte[] fileBytes = Files.readAllBytes(vaultPath);
        Envelope envelope = parseEnvelope(fileBytes);
        VaultCipher cipher = cipherRegistry.require(envelope.payload().algorithmId());
        byte[] plaintext = cipher.decrypt(envelope.payload(), masterPassword, envelope.headerBytes());
        try {
            VaultData vault = VaultCodec.decode(plaintext);
            int removedDuplicates = vault.deduplicate();
            return new LoadedVault(vault, envelope.payload().algorithmId(), removedDuplicates);
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    public record LoadedVault(VaultData vault, String algorithmId, int removedDuplicates) {
    }

    private record Envelope(byte[] headerBytes, EncryptedPayload payload) {
    }
}
