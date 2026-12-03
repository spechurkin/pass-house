package com.passhouse.crypto;

public final class VaultCryptoException extends Exception {

    private final Reason reason;

    public VaultCryptoException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    public VaultCryptoException(Reason reason, String message, Throwable cause) {
        super(message, cause);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }

    public enum Reason {
        INVALID_PASSWORD_OR_CORRUPTED,
        UNSUPPORTED_ALGORITHM,
        CRYPTO_ERROR
    }
}
