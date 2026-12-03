package com.passhouse.crypto;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;

public final class AesGcmPbkdf2Cipher implements VaultCipher {

    public static final String ALGORITHM_ID = "AES-256-GCM-PBKDF2";
    public static final int DEFAULT_ITERATIONS = 600_000;

    private static final int MIN_ITERATIONS = 10_000;
    private static final int MAX_ITERATIONS = 10_000_000;
    private static final int SALT_BYTES = 16;
    private static final int IV_BYTES = 12;
    private static final int PARAMS_BYTES = Integer.BYTES + SALT_BYTES + IV_BYTES;
    private static final int KEY_BITS = 256;
    private static final int TAG_BITS = 128;
    private static final String KDF_ALGORITHM = "PBKDF2WithHmacSHA256";
    private static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";

    private final int iterations;
    private final SecureRandom secureRandom;

    public AesGcmPbkdf2Cipher() {
        this(DEFAULT_ITERATIONS);
    }

    public AesGcmPbkdf2Cipher(int iterations) {
        if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
            throw new IllegalArgumentException(
                    "PBKDF2 iterations must be between " + MIN_ITERATIONS + " and " + MAX_ITERATIONS
            );
        }
        this.iterations = iterations;
        this.secureRandom = new SecureRandom();
    }

    private static void validatePassword(char[] masterPassword) throws VaultCryptoException {
        if (masterPassword == null || masterPassword.length == 0) {
            throw new VaultCryptoException(
                    VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED,
                    "Master password must not be empty"
            );
        }
    }

    private static byte[] deriveKey(char[] password, byte[] salt, int iterations) throws GeneralSecurityException {
        PBEKeySpec spec = new PBEKeySpec(password, salt, iterations, KEY_BITS);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance(KDF_ALGORITHM);
            return factory.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
        }
    }

    @Override
    public String algorithmId() {
        return ALGORITHM_ID;
    }

    @Override
    public EncryptedPayload encrypt(byte[] plaintext, char[] masterPassword, byte[] headerAad)
            throws VaultCryptoException {
        validatePassword(masterPassword);
        byte[] salt = new byte[SALT_BYTES];
        byte[] iv = new byte[IV_BYTES];
        secureRandom.nextBytes(salt);
        secureRandom.nextBytes(iv);

        byte[] params = ByteBuffer.allocate(PARAMS_BYTES)
                .putInt(iterations)
                .put(salt)
                .put(iv)
                .array();

        byte[] keyBytes = null;
        try {
            keyBytes = deriveKey(masterPassword, salt, iterations);
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(TAG_BITS, iv));
            if (headerAad != null && headerAad.length > 0) {
                cipher.updateAAD(headerAad);
            }
            cipher.updateAAD(params);
            byte[] ciphertext = cipher.doFinal(plaintext);
            return new EncryptedPayload(ALGORITHM_ID, params, ciphertext);
        } catch (GeneralSecurityException e) {
            throw new VaultCryptoException(VaultCryptoException.Reason.CRYPTO_ERROR, "Failed to encrypt vault", e);
        } finally {
            if (keyBytes != null) {
                Arrays.fill(keyBytes, (byte) 0);
            }
        }
    }

    @Override
    public byte[] decrypt(EncryptedPayload payload, char[] masterPassword, byte[] headerAad)
            throws VaultCryptoException {
        validatePassword(masterPassword);
        if (!ALGORITHM_ID.equals(payload.algorithmId())) {
            throw new VaultCryptoException(
                    VaultCryptoException.Reason.UNSUPPORTED_ALGORITHM,
                    "Unexpected algorithm: " + payload.algorithmId()
            );
        }

        byte[] params = payload.params();
        if (params.length != PARAMS_BYTES) {
            throw new VaultCryptoException(
                    VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED,
                    "Invalid cipher parameter block"
            );
        }

        ByteBuffer buffer = ByteBuffer.wrap(params);
        int storedIterations = buffer.getInt();
        if (storedIterations < MIN_ITERATIONS || storedIterations > MAX_ITERATIONS) {
            throw new VaultCryptoException(
                    VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED,
                    "Unsupported PBKDF2 iteration count"
            );
        }
        byte[] salt = new byte[SALT_BYTES];
        byte[] iv = new byte[IV_BYTES];
        buffer.get(salt);
        buffer.get(iv);

        byte[] keyBytes = null;
        try {
            keyBytes = deriveKey(masterPassword, salt, storedIterations);
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(keyBytes, "AES"), new GCMParameterSpec(TAG_BITS, iv));
            if (headerAad != null && headerAad.length > 0) {
                cipher.updateAAD(headerAad);
            }
            cipher.updateAAD(params);
            return cipher.doFinal(payload.ciphertext());
        } catch (AEADBadTagException e) {
            throw new VaultCryptoException(
                    VaultCryptoException.Reason.INVALID_PASSWORD_OR_CORRUPTED,
                    "Incorrect master password or corrupted vault file",
                    e
            );
        } catch (GeneralSecurityException e) {
            throw new VaultCryptoException(VaultCryptoException.Reason.CRYPTO_ERROR, "Failed to decrypt vault", e);
        } finally {
            if (keyBytes != null) {
                Arrays.fill(keyBytes, (byte) 0);
            }
        }
    }
}
