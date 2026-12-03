package com.passhouse.crypto;

import java.util.Objects;

public record EncryptedPayload(String algorithmId, byte[] params, byte[] ciphertext) {

    public EncryptedPayload {
        Objects.requireNonNull(algorithmId, "algorithmId must not be null");
        if (algorithmId.isBlank()) {
            throw new IllegalArgumentException("algorithmId must not be blank");
        }
        Objects.requireNonNull(params, "params must not be null");
        Objects.requireNonNull(ciphertext, "ciphertext must not be null");
        params = params.clone();
        ciphertext = ciphertext.clone();
    }

    @Override
    public byte[] params() {
        return params.clone();
    }

    @Override
    public byte[] ciphertext() {
        return ciphertext.clone();
    }
}
