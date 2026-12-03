package com.passhouse.crypto;

/**
 * Extensible encryption SPI for local vault protection.
 * Additional implementations can be registered via {@link CipherRegistry#register(VaultCipher)}
 * or discovered automatically through {@link java.util.ServiceLoader}.
 */
public interface VaultCipher {

    String algorithmId();

    EncryptedPayload encrypt(byte[] plaintext, char[] masterPassword, byte[] headerAad)
            throws VaultCryptoException;

    byte[] decrypt(EncryptedPayload payload, char[] masterPassword, byte[] headerAad)
            throws VaultCryptoException;
}
