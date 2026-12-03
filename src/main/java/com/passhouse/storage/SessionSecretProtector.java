package com.passhouse.storage;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.lang.invoke.VarHandle;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;

public interface SessionSecretProtector {

    static SessionSecretProtector createDefault(Path sessionDir) {
        String os = System.getProperty("os.name", "").toLowerCase(Locale.ROOT);
        if (os.contains("win")) {
            return new WindowsDpapiProtector();
        }
        return new LocalKeyFileProtector(sessionDir.resolve("session.key"));
    }

    byte[] protect(byte[] plaintext) throws IOException;

    byte[] unprotect(byte[] protectedBytes) throws IOException;

    final class WindowsDpapiProtector implements SessionSecretProtector {

        private static final int CRYPTPROTECT_UI_FORBIDDEN = 0x1;
        private static final byte[] APP_ENTROPY = "PasswordManager-Session-v1".getBytes(StandardCharsets.UTF_8);

        private static final StructLayout DATA_BLOB_LAYOUT = buildDataBlobLayout();
        private static final VarHandle CB_DATA = DATA_BLOB_LAYOUT.varHandle(
                MemoryLayout.PathElement.groupElement("cbData")
        );
        private static final VarHandle PB_DATA = DATA_BLOB_LAYOUT.varHandle(
                MemoryLayout.PathElement.groupElement("pbData")
        );

        private static final MethodHandle CRYPT_PROTECT_DATA;
        private static final MethodHandle CRYPT_UNPROTECT_DATA;
        private static final MethodHandle LOCAL_FREE;

        static {
            Linker linker = Linker.nativeLinker();
            SymbolLookup crypt32 = SymbolLookup.libraryLookup("crypt32.dll", Arena.global());
            SymbolLookup kernel32 = SymbolLookup.libraryLookup("kernel32.dll", Arena.global());

            FunctionDescriptor dpapiDesc = FunctionDescriptor.of(
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.ADDRESS,
                    ValueLayout.JAVA_INT,
                    ValueLayout.ADDRESS
            );

            CRYPT_PROTECT_DATA = linker.downcallHandle(
                    crypt32.find("CryptProtectData").orElseThrow(),
                    dpapiDesc
            );
            CRYPT_UNPROTECT_DATA = linker.downcallHandle(
                    crypt32.find("CryptUnprotectData").orElseThrow(),
                    dpapiDesc
            );
            LOCAL_FREE = linker.downcallHandle(
                    kernel32.find("LocalFree").orElseThrow(),
                    FunctionDescriptor.of(ValueLayout.ADDRESS, ValueLayout.ADDRESS)
            );
        }

        private static StructLayout buildDataBlobLayout() {
            long ptrAlign = ValueLayout.ADDRESS.byteAlignment();
            long intSize = ValueLayout.JAVA_INT.byteSize();
            if (ptrAlign > intSize) {
                return MemoryLayout.structLayout(
                        ValueLayout.JAVA_INT.withName("cbData"),
                        MemoryLayout.paddingLayout(ptrAlign - intSize),
                        ValueLayout.ADDRESS.withName("pbData")
                );
            }
            return MemoryLayout.structLayout(
                    ValueLayout.JAVA_INT.withName("cbData"),
                    ValueLayout.ADDRESS.withName("pbData")
            );
        }

        private static byte[] invokeDpapi(MethodHandle fn, byte[] input, boolean zeroInput) throws IOException {
            try (Arena arena = Arena.ofConfined()) {
                MemorySegment inBuf = arena.allocate(input.length);
                MemorySegment.copy(input, 0, inBuf, ValueLayout.JAVA_BYTE, 0, input.length);
                MemorySegment inBlob = arena.allocate(DATA_BLOB_LAYOUT);
                CB_DATA.set(inBlob, 0L, input.length);
                PB_DATA.set(inBlob, 0L, inBuf);

                MemorySegment entropyBuf = arena.allocate(APP_ENTROPY.length);
                MemorySegment.copy(APP_ENTROPY, 0, entropyBuf, ValueLayout.JAVA_BYTE, 0, APP_ENTROPY.length);
                MemorySegment entropyBlob = arena.allocate(DATA_BLOB_LAYOUT);
                CB_DATA.set(entropyBlob, 0L, APP_ENTROPY.length);
                PB_DATA.set(entropyBlob, 0L, entropyBuf);

                MemorySegment outBlob = arena.allocate(DATA_BLOB_LAYOUT);

                int ok;
                try {
                    ok = (int) fn.invokeExact(
                            inBlob,
                            MemorySegment.NULL,
                            entropyBlob,
                            MemorySegment.NULL,
                            MemorySegment.NULL,
                            CRYPTPROTECT_UI_FORBIDDEN,
                            outBlob
                    );
                } finally {
                    if (zeroInput) {
                        inBuf.fill((byte) 0);
                    }
                }

                if (ok == 0) {
                    throw new IOException("Windows DPAPI operation failed");
                }

                int outLen = (int) CB_DATA.get(outBlob, 0L);
                MemorySegment outPtr = (MemorySegment) PB_DATA.get(outBlob, 0L);
                if (outLen <= 0 || outPtr.equals(MemorySegment.NULL)) {
                    throw new IOException("Windows DPAPI returned empty output");
                }

                MemorySegment outView = outPtr.reinterpret(outLen);
                try {
                    return outView.toArray(ValueLayout.JAVA_BYTE);
                } finally {
                    outView.fill((byte) 0);
                    MemorySegment ignored = (MemorySegment) LOCAL_FREE.invokeExact(outPtr);
                }
            } catch (IOException e) {
                throw e;
            } catch (Throwable t) {
                throw new IOException("Windows DPAPI call error: " + t.getMessage(), t);
            }
        }

        @Override
        public byte[] protect(byte[] plaintext) throws IOException {
            if (plaintext == null || plaintext.length == 0) {
                throw new IOException("Secret must not be empty");
            }
            return invokeDpapi(CRYPT_PROTECT_DATA, plaintext, true);
        }

        @Override
        public byte[] unprotect(byte[] protectedBytes) throws IOException {
            if (protectedBytes == null || protectedBytes.length == 0) {
                throw new IOException("Protected secret must not be empty");
            }
            return invokeDpapi(CRYPT_UNPROTECT_DATA, protectedBytes, false);
        }
    }

    final class LocalKeyFileProtector implements SessionSecretProtector {

        private static final int KEY_BYTES = 32;
        private static final int IV_BYTES = 12;
        private static final int TAG_BITS = 128;
        private static final byte[] AAD = "PasswordManager-Session-v1".getBytes(StandardCharsets.UTF_8);

        private final Path keyFile;
        private final SecureRandom secureRandom = new SecureRandom();

        public LocalKeyFileProtector(Path keyFile) {
            this.keyFile = keyFile;
        }

        @Override
        public byte[] protect(byte[] plaintext) throws IOException {
            if (plaintext == null || plaintext.length == 0) {
                throw new IOException("Secret must not be empty");
            }
            byte[] key = loadOrCreateKey();
            try {
                byte[] iv = new byte[IV_BYTES];
                secureRandom.nextBytes(iv);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, iv));
                cipher.updateAAD(AAD);
                byte[] ciphertext = cipher.doFinal(plaintext);
                byte[] combined = new byte[IV_BYTES + ciphertext.length];
                System.arraycopy(iv, 0, combined, 0, IV_BYTES);
                System.arraycopy(ciphertext, 0, combined, IV_BYTES, ciphertext.length);
                return combined;
            } catch (GeneralSecurityException e) {
                throw new IOException("Failed to protect session secret", e);
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        }

        @Override
        public byte[] unprotect(byte[] protectedBytes) throws IOException {
            if (protectedBytes == null || protectedBytes.length <= IV_BYTES) {
                throw new IOException("Invalid protected session secret");
            }
            if (!Files.isRegularFile(keyFile)) {
                throw new IOException("Session key file missing");
            }
            byte[] key = Files.readAllBytes(keyFile);
            if (key.length != KEY_BYTES) {
                Arrays.fill(key, (byte) 0);
                throw new IOException("Invalid session key length");
            }
            try {
                byte[] iv = Arrays.copyOfRange(protectedBytes, 0, IV_BYTES);
                byte[] ciphertext = Arrays.copyOfRange(protectedBytes, IV_BYTES, protectedBytes.length);
                Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
                cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(TAG_BITS, iv));
                cipher.updateAAD(AAD);
                return cipher.doFinal(ciphertext);
            } catch (GeneralSecurityException e) {
                throw new IOException("Failed to unprotect session secret", e);
            } finally {
                Arrays.fill(key, (byte) 0);
            }
        }

        private synchronized byte[] loadOrCreateKey() throws IOException {
            if (Files.isRegularFile(keyFile)) {
                byte[] existing = Files.readAllBytes(keyFile);
                if (existing.length == KEY_BYTES) {
                    return existing;
                }
                Arrays.fill(existing, (byte) 0);
            }
            byte[] key = new byte[KEY_BYTES];
            secureRandom.nextBytes(key);
            VaultStorage.writeAtomically(keyFile, key);
            return key;
        }
    }
}
