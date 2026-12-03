package com.passhouse.crypto;

import java.util.*;

public final class CipherRegistry {

    private final Map<String, VaultCipher> ciphers = new LinkedHashMap<>();
    private volatile String defaultAlgorithmId;

    public CipherRegistry(VaultCipher defaultCipher) {
        Objects.requireNonNull(defaultCipher, "defaultCipher must not be null");
        register(defaultCipher);
        this.defaultAlgorithmId = defaultCipher.algorithmId();
    }

    public static CipherRegistry createDefault() {
        CipherRegistry registry = new CipherRegistry(new AesGcmPbkdf2Cipher());
        for (VaultCipher discovered : ServiceLoader.load(VaultCipher.class)) {
            registry.register(discovered);
        }
        return registry;
    }

    public synchronized void register(VaultCipher cipher) {
        Objects.requireNonNull(cipher, "cipher must not be null");
        ciphers.put(cipher.algorithmId(), cipher);
    }

    public synchronized void setDefaultAlgorithm(String algorithmId) throws VaultCryptoException {
        if (!ciphers.containsKey(algorithmId)) {
            throw new VaultCryptoException(
                    VaultCryptoException.Reason.UNSUPPORTED_ALGORITHM,
                    "Unknown encryption algorithm: " + algorithmId
            );
        }
        this.defaultAlgorithmId = algorithmId;
    }

    public synchronized VaultCipher defaultCipher() {
        return ciphers.get(defaultAlgorithmId);
    }

    public synchronized VaultCipher require(String algorithmId) throws VaultCryptoException {
        VaultCipher cipher = ciphers.get(algorithmId);
        if (cipher == null) {
            throw new VaultCryptoException(
                    VaultCryptoException.Reason.UNSUPPORTED_ALGORITHM,
                    "Unsupported encryption algorithm: " + algorithmId
            );
        }
        return cipher;
    }

    public synchronized Set<String> availableAlgorithmIds() {
        return Collections.unmodifiableSet(ciphers.keySet());
    }
}
