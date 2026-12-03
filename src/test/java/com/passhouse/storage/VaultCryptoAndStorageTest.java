package com.passhouse.storage;

import com.passhouse.crypto.*;
import com.passhouse.model.PasswordEntry;
import com.passhouse.model.PasswordGroup;
import com.passhouse.model.VaultData;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

final class VaultCryptoAndStorageTest {

    @TempDir
    Path tempDir;

    private static void writeUtf(java.io.DataOutputStream out, String value) throws Exception {
        byte[] bytes = value.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        out.writeInt(bytes.length);
        out.write(bytes);
    }

    @Test
    void roundTripWithDefaultAesGcmPbkdf2Cipher() throws Exception {
        CipherRegistry registry = new CipherRegistry(new AesGcmPbkdf2Cipher(20_000));
        VaultStorage storage = new VaultStorage(registry);
        Path vaultFile = tempDir.resolve("vault.phdb");

        VaultData original = VaultData.createDefault();
        PasswordGroup custom = original.addGroup("Банки", "bank");
        original.updateGroupIcon(PasswordGroup.INTERNET_ID, "cloud");
        original.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID,
                "https://www.github.com/login",
                "alice@example.com",
                "S3cr3t!Pass",
                List.of("work", "dev"),
                "Main account"
        ));
        original.addEntry(PasswordEntry.create(
                custom.id(),
                "https://bank.example.ru",
                "",
                "998877",
                List.of("финансы"),
                ""
        ));

        char[] password = "MasterPassword!2026".toCharArray();
        storage.save(vaultFile, original, password);

        VaultStorage.LoadedVault loaded = storage.load(vaultFile, password);
        assertEquals(AesGcmPbkdf2Cipher.ALGORITHM_ID, loaded.algorithmId());
        assertEquals(0, loaded.removedDuplicates());
        assertEquals(4, loaded.vault().groups().size());
        assertEquals(2, loaded.vault().entries().size());
        assertEquals("github.com", loaded.vault().entries().get(0).domain());
        assertEquals("S3cr3t!Pass", loaded.vault().entries().get(0).password());
        assertEquals(List.of("work", "dev"), loaded.vault().entries().get(0).tags());
        assertEquals("", loaded.vault().entries().get(1).username());
        assertEquals("Банки", loaded.vault().groups().get(3).customName());
        assertEquals("bank", loaded.vault().groups().get(3).icon());
        assertEquals("cloud", loaded.vault().groups().get(0).icon());
    }

    @Test
    void wrongMasterPasswordFailsAuthentication() throws Exception {
        CipherRegistry registry = new CipherRegistry(new AesGcmPbkdf2Cipher(20_000));
        VaultStorage storage = new VaultStorage(registry);
        Path vaultFile = tempDir.resolve("wrong-pass.phdb");

        storage.save(vaultFile, VaultData.createDefault(), "correct-password".toCharArray());

        VaultCryptoException ex = assertThrows(
                VaultCryptoException.class,
                () -> storage.load(vaultFile, "wrong-password".toCharArray())
        );
        assertEquals(VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED, ex.reason());
    }

    @Test
    void tamperedVaultFileFailsAuthentication() throws Exception {
        CipherRegistry registry = new CipherRegistry(new AesGcmPbkdf2Cipher(20_000));
        VaultStorage storage = new VaultStorage(registry);
        Path vaultFile = tempDir.resolve("tampered.phdb");

        storage.save(vaultFile, VaultData.createDefault(), "secret".toCharArray());
        byte[] bytes = Files.readAllBytes(vaultFile);
        bytes[bytes.length - 1] ^= 0x55;
        Files.write(vaultFile, bytes);

        VaultCryptoException ex = assertThrows(
                VaultCryptoException.class,
                () -> storage.load(vaultFile, "secret".toCharArray())
        );
        assertEquals(VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED, ex.reason());
    }

    @Test
    void supportsPluggableCustomCipherExtension() throws Exception {
        VaultCipher xorTestCipher = new VaultCipher() {
            @Override
            public String algorithmId() {
                return "TEST-CUSTOM-CIPHER-V1";
            }

            @Override
            public EncryptedPayload encrypt(byte[] plaintext, char[] masterPassword, byte[] headerAad) {
                byte mask = (byte) masterPassword[0];
                byte[] out = new byte[plaintext.length];
                for (int i = 0; i < plaintext.length; i++) {
                    out[i] = (byte) (plaintext[i] ^ mask);
                }
                return new EncryptedPayload(algorithmId(), new byte[]{mask}, out);
            }

            @Override
            public byte[] decrypt(EncryptedPayload payload, char[] masterPassword, byte[] headerAad) {
                byte mask = (byte) masterPassword[0];
                byte[] cipher = payload.ciphertext();
                byte[] out = new byte[cipher.length];
                for (int i = 0; i < cipher.length; i++) {
                    out[i] = (byte) (cipher[i] ^ mask);
                }
                return out;
            }
        };

        CipherRegistry extendedRegistry = new CipherRegistry(new AesGcmPbkdf2Cipher(20_000));
        extendedRegistry.register(xorTestCipher);
        VaultStorage storage = new VaultStorage(extendedRegistry);
        Path vaultFile = tempDir.resolve("custom-alg.phdb");

        VaultData vault = VaultData.createDefault();
        vault.addEntry(PasswordEntry.create(
                PasswordGroup.INTERNET_ID, "https://example.org", "bob", "pw123", List.of("test"), ""
        ));

        storage.save(vaultFile, vault, "K".toCharArray(), "TEST-CUSTOM-CIPHER-V1");

        VaultStorage.LoadedVault loaded = storage.load(vaultFile, "K".toCharArray());
        assertEquals("TEST-CUSTOM-CIPHER-V1", loaded.algorithmId());
        assertEquals("example.org", loaded.vault().entries().getFirst().domain());

        VaultStorage defaultOnlyStorage = new VaultStorage(new CipherRegistry(new AesGcmPbkdf2Cipher(20_000)));
        VaultCryptoException ex = assertThrows(
                VaultCryptoException.class,
                () -> defaultOnlyStorage.load(vaultFile, "K".toCharArray())
        );
        assertEquals(VaultCryptoException.Reason.UNSUPPORTED_ALGORITHM, ex.reason());
    }

    @Test
    void defaultCipherEncryptsAndDecryptsAtProductionIterations() throws Exception {
        AesGcmPbkdf2Cipher cipher = new AesGcmPbkdf2Cipher();
        byte[] plaintext = "vault-payload-check".getBytes();
        byte[] aad = "PMV1".getBytes();
        char[] password = "strong-master-password".toCharArray();

        EncryptedPayload encrypted = cipher.encrypt(plaintext, password, aad);
        byte[] decrypted = cipher.decrypt(encrypted, password, aad);
        assertArrayEquals(plaintext, decrypted);
    }

    @Test
    void decodesLegacyV1PayloadWithDefaultGroupIcons() throws Exception {
        java.io.ByteArrayOutputStream baos = new java.io.ByteArrayOutputStream();
        try (java.io.DataOutputStream out = new java.io.DataOutputStream(baos)) {
            out.writeInt(1); // v1 payload
            out.writeInt(2); // 2 groups
            writeUtf(out, PasswordGroup.INTERNET_ID);
            writeUtf(out, "");
            out.writeBoolean(true);
            writeUtf(out, "custom-1");
            writeUtf(out, "Work");
            out.writeBoolean(false);
            out.writeInt(0); // 0 entries
        }

        VaultData decoded = VaultCodec.decode(baos.toByteArray());
        assertEquals(2, decoded.groups().size());
        assertEquals("globe", decoded.groups().get(0).icon());
        assertEquals(PasswordGroup.DEFAULT_ICON, decoded.groups().get(1).icon());
    }
}
