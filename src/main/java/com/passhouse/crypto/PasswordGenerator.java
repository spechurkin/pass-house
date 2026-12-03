package com.passhouse.crypto;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;

/**
 * Cryptographically strong password and EFF-wordlist passphrase generator.
 *
 * <p>Character password generation deduplicates the allowed alphabet and samples every
 * position independently and uniformly with {@link SecureRandom}, giving each allowed
 * character strictly equal weight.
 */
public final class PasswordGenerator {

    public static final String UPPERCASE = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    public static final String LOWERCASE = "abcdefghijklmnopqrstuvwxyz";
    public static final String DIGITS = "0123456789";
    public static final String SPECIAL = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";
    public static final String AMBIGUOUS = "Il1Oo0|`'\"";

    public static final int MIN_LENGTH = 4;
    public static final int MAX_LENGTH = 4096;
    public static final int DEFAULT_LENGTH = 20;

    public static final int MIN_WORDS = 2;
    public static final int MAX_WORDS = 128;
    public static final int DEFAULT_WORDS = 6;
    private static final int MIN_PASSPHRASE_CHARS = 8;
    private static final String EFF_WORDLIST_RESOURCE = "/wordlists/eff_large_wordlist.txt";

    private static final SecureRandom RANDOM = new SecureRandom();
    private static volatile List<String> cachedWordlist;

    private PasswordGenerator() {
    }

    public static String generate(int length) {
        int clamped = Math.clamp(length, MIN_LENGTH, MAX_LENGTH);
        return generate(new PasswordOptions(clamped, buildAlphabet(true, true, true, true, false)));
    }

    public static String generate(PasswordOptions options) {
        Objects.requireNonNull(options, "options must not be null");
        if (options.length() < MIN_LENGTH || options.length() > MAX_LENGTH) {
            throw new IllegalArgumentException(
                    "Password length must be between " + MIN_LENGTH + " and " + MAX_LENGTH);
        }

        String alphabet = options.allowedChars();
        if (alphabet.isEmpty()) {
            throw new IllegalArgumentException("Allowed character set must not be empty");
        }

        int length = options.length();
        int bound = alphabet.length();
        char[] candidate = new char[length];
        try {
            for (int i = 0; i < length; i++) {
                candidate[i] = alphabet.charAt(RANDOM.nextInt(bound));
            }
            return new String(candidate);
        } finally {
            Arrays.fill(candidate, '\0');
        }
    }

    public static String generatePassphrase(PassphraseOptions options) {
        Objects.requireNonNull(options, "options must not be null");
        if (options.wordCount() < MIN_WORDS || options.wordCount() > MAX_WORDS) {
            throw new IllegalArgumentException(
                    "Word count must be between " + MIN_WORDS + " and " + MAX_WORDS);
        }

        List<String> words = effWordlist();
        String sep = options.separator().value();
        int wordCount = options.wordCount();

        while (true) {
            int digitWordIndex = options.includeNumber() ? RANDOM.nextInt(wordCount) : -1;
            int digitValue = options.includeNumber() ? RANDOM.nextInt(10) : -1;
            StringBuilder sb = new StringBuilder(wordCount * 8);
            for (int i = 0; i < wordCount; i++) {
                if (i > 0 && !sep.isEmpty()) {
                    sb.append(sep);
                }
                String word = words.get(RANDOM.nextInt(words.size()));
                if (options.capitalize() && !word.isEmpty()) {
                    sb.append(Character.toUpperCase(word.charAt(0)));
                    sb.append(word.substring(1));
                } else {
                    sb.append(word);
                }
                if (i == digitWordIndex) {
                    sb.append(digitValue);
                }
            }
            if (sb.length() >= MIN_PASSPHRASE_CHARS) {
                return sb.toString();
            }
        }
    }

    public static String buildAlphabet(
            boolean includeUpper,
            boolean includeLower,
            boolean includeDigits,
            boolean includeSpecial,
            boolean excludeAmbiguous
    ) {
        StringBuilder sb = new StringBuilder(94);
        if (includeUpper) {
            sb.append(UPPERCASE);
        }
        if (includeLower) {
            sb.append(LOWERCASE);
        }
        if (includeDigits) {
            sb.append(DIGITS);
        }
        if (includeSpecial) {
            sb.append(SPECIAL);
        }
        String raw = excludeAmbiguous ? filterOut(sb.toString(), AMBIGUOUS) : sb.toString();
        return deduplicateChars(raw);
    }

    public static String deduplicateChars(String raw) {
        if (raw == null || raw.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(raw.length());
        Set<Character> seen = new HashSet<>();
        for (int i = 0; i < raw.length(); i++) {
            char ch = raw.charAt(i);
            if (ch == '\r' || ch == '\n' || ch == '\0') {
                continue;
            }
            if (seen.add(ch)) {
                sb.append(ch);
            }
        }
        return sb.toString();
    }

    public static String mergeUnique(String base, String toAdd) {
        return deduplicateChars((base == null ? "" : base) + (toAdd == null ? "" : toAdd));
    }

    public static String filterOut(String source, String toRemove) {
        if (source == null || source.isEmpty()) {
            return "";
        }
        if (toRemove == null || toRemove.isEmpty()) {
            return deduplicateChars(source);
        }
        StringBuilder sb = new StringBuilder(source.length());
        for (int i = 0; i < source.length(); i++) {
            char ch = source.charAt(i);
            if (toRemove.indexOf(ch) < 0) {
                sb.append(ch);
            }
        }
        return deduplicateChars(sb.toString());
    }

    public static List<String> effWordlist() {
        List<String> local = cachedWordlist;
        if (local != null) {
            return local;
        }
        synchronized (PasswordGenerator.class) {
            if (cachedWordlist == null) {
                cachedWordlist = loadEffWordlist();
            }
            return cachedWordlist;
        }
    }

    private static List<String> loadEffWordlist() {
        try (InputStream in = PasswordGenerator.class.getResourceAsStream(EFF_WORDLIST_RESOURCE)) {
            if (in == null) {
                throw new IllegalStateException("Bundled EFF wordlist resource not found: " + EFF_WORDLIST_RESOURCE);
            }
            List<String> words = createWordsList(in);
            if (words.isEmpty()) {
                throw new IllegalStateException("Bundled EFF wordlist is empty");
            }
            return List.copyOf(words);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to load EFF wordlist", e);
        }
    }

    private static List<String> createWordsList(InputStream in) throws IOException {
        List<String> words = new ArrayList<>(7776);
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                if (line.isBlank()) {
                    continue;
                }
                int tab = line.indexOf('\t');
                if (tab < 0 || tab + 1 >= line.length()) {
                    throw new IllegalStateException("Malformed EFF wordlist entry: " + line);
                }
                words.add(line.substring(tab + 1).trim().toLowerCase(Locale.ROOT));
            }
        }
        return words;
    }

    public enum PassphraseSeparator {
        HYPHEN("-"),
        UNDERSCORE("_"),
        DOT("."),
        SPACE(" "),
        NONE("");

        private final String value;

        PassphraseSeparator(String value) {
            this.value = value;
        }

        public String value() {
            return value;
        }
    }

    public record PasswordOptions(int length, String allowedChars) {

        public PasswordOptions {
            allowedChars = deduplicateChars(allowedChars);
        }

        public static PasswordOptions defaults() {
            return new PasswordOptions(DEFAULT_LENGTH, buildAlphabet(true, true, true, true, false));
        }

        public static PasswordOptions fromClasses(
                int length,
                boolean includeUpper,
                boolean includeLower,
                boolean includeDigits,
                boolean includeSpecial,
                boolean excludeAmbiguous
        ) {
            return new PasswordOptions(
                    length,
                    buildAlphabet(includeUpper, includeLower, includeDigits, includeSpecial, excludeAmbiguous)
            );
        }
    }

    public record PassphraseOptions(
            int wordCount,
            PassphraseSeparator separator,
            boolean capitalize,
            boolean includeNumber
    ) {
        public PassphraseOptions {
            separator = separator == null ? PassphraseSeparator.HYPHEN : separator;
        }

        public static PassphraseOptions defaults() {
            return new PassphraseOptions(DEFAULT_WORDS, PassphraseSeparator.HYPHEN, false, false);
        }
    }
}
