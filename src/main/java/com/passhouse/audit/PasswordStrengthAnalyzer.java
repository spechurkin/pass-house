package com.passhouse.audit;

import com.passhouse.crypto.PasswordGenerator;

import java.util.*;

/**
 * Local password strength and entropy evaluator for both random character passwords
 * and EFF-wordlist passphrases.
 */
public final class PasswordStrengthAnalyzer {

    private static final double LOG2 = Math.log(2.0);
    private static final double OFFLINE_GUESSES_PER_SECOND = 1e10;
    private static final String[] KEYBOARD_ROWS = {
            "qwertyuiop",
            "asdfghjkl",
            "zxcvbnm",
            "1234567890"
    };

    private PasswordStrengthAnalyzer() {
    }

    public static StrengthReport analyze(String password) {
        return analyze(password, null, 0);
    }

    public static StrengthReport analyze(String password, int knownAlphabetSize) {
        return analyze(password, null, knownAlphabetSize);
    }

    public static StrengthReport analyze(String password, PasswordGenerator.PassphraseOptions passphraseOptions) {
        return analyze(password, passphraseOptions, 0);
    }

    private static StrengthReport analyze(
            String password,
            PasswordGenerator.PassphraseOptions passphraseOptions,
            int knownAlphabetSize
    ) {
        if (password == null || password.isEmpty()) {
            return new StrengthReport(
                    StrengthLevel.VERY_WEAK,
                    0.0,
                    0,
                    0,
                    false,
                    false,
                    false,
                    false,
                    "generator.crack.instant",
                    List.of()
            );
        }

        boolean hasUpper = false;
        boolean hasLower = false;
        boolean hasDigits = false;
        boolean hasSpecial = false;
        boolean hasNonAscii = false;

        Set<Character> uniqueChars = new HashSet<>();
        for (int i = 0; i < password.length(); i++) {
            char ch = password.charAt(i);
            uniqueChars.add(ch);
            if (ch >= 'A' && ch <= 'Z') {
                hasUpper = true;
            } else if (ch >= 'a' && ch <= 'z') {
                hasLower = true;
            } else if (ch >= '0' && ch <= '9') {
                hasDigits = true;
            } else if (ch >= 0x20 && ch <= 0x7E) {
                hasSpecial = true;
            } else {
                hasNonAscii = true;
            }
        }

        int charsetSize = 0;
        if (hasUpper) {
            charsetSize += 26;
        }
        if (hasLower) {
            charsetSize += 26;
        }
        if (hasDigits) {
            charsetSize += 10;
        }
        if (hasSpecial) {
            charsetSize += 33;
        }
        if (hasNonAscii) {
            charsetSize += 64;
        }

        int length = password.length();
        double entropyBits;
        List<String> issues = new ArrayList<>();

        if (passphraseOptions != null) {
            int dictSize = PasswordGenerator.effWordlist().size();
            entropyBits = passphraseOptions.wordCount() * log2(dictSize);
            if (passphraseOptions.includeNumber()) {
                entropyBits += log2(10.0) + log2(passphraseOptions.wordCount());
            }
            if (passphraseOptions.wordCount() < 4) {
                issues.add("generator.issue.few_words");
            }
        } else if (knownAlphabetSize > 0) {
            charsetSize = knownAlphabetSize;
            entropyBits = knownAlphabetSize > 1 ? length * log2(knownAlphabetSize) : 0.0;
            if (length < 12) {
                issues.add("generator.issue.too_short");
            }
            if (knownAlphabetSize < 16) {
                issues.add("generator.issue.low_variety");
            }
        } else {
            double effectiveLength = computeEffectiveLength(password, uniqueChars.size());
            entropyBits = charsetSize > 1 ? effectiveLength * log2(charsetSize) : 0.0;

            if (length < 12) {
                issues.add("generator.issue.too_short");
            }
            int classes = (hasUpper ? 1 : 0) + (hasLower ? 1 : 0) + (hasDigits ? 1 : 0) + (hasSpecial || hasNonAscii ? 1 : 0);
            if (classes < 3 && length < 20) {
                issues.add("generator.issue.low_variety");
            }
            if (hasRepeatedRun(password)) {
                issues.add("generator.issue.repeated_chars");
            }
            if (hasSequentialRun(password)) {
                issues.add("generator.issue.sequential_pattern");
            }
        }

        StrengthLevel level = classify(entropyBits);
        String crackTimeKey = estimateCrackTimeKey(entropyBits);

        return new StrengthReport(
                level,
                entropyBits,
                length,
                charsetSize,
                hasUpper,
                hasLower,
                hasDigits,
                hasSpecial || hasNonAscii,
                crackTimeKey,
                issues
        );
    }

    private static double computeEffectiveLength(String password, int uniqueCount) {
        int len = password.length();
        double effective = len;

        // Discount consecutive identical characters (e.g., "aaaa").
        int repeatPenalty = 0;
        int run = 1;
        for (int i = 1; i < len; i++) {
            if (password.charAt(i) == password.charAt(i - 1)) {
                run++;
                if (run >= 2) {
                    repeatPenalty++;
                }
            } else {
                run = 1;
            }
        }
        effective -= repeatPenalty * 0.75;

        // Discount simple sequential / keyboard runs of length >= 3.
        if (hasSequentialRun(password)) {
            effective *= 0.8;
        }

        // Discount extremely low unique-character diversity on longer strings.
        if (len >= 6 && uniqueCount <= 2) {
            effective = Math.min(effective, uniqueCount * 1.5);
        }

        return Math.max(1.0, effective);
    }

    private static boolean hasRepeatedRun(String password) {
        int run = 1;
        for (int i = 1; i < password.length(); i++) {
            if (password.charAt(i) == password.charAt(i - 1)) {
                run++;
                if (run >= 3) {
                    return true;
                }
            } else {
                run = 1;
            }
        }
        return false;
    }

    private static boolean hasSequentialRun(String password) {
        if (password.length() < 4) {
            return false;
        }
        String lower = password.toLowerCase(Locale.ROOT);
        int asc = 1;
        int desc = 1;
        for (int i = 1; i < lower.length(); i++) {
            char prev = lower.charAt(i - 1);
            char curr = lower.charAt(i);
            if (Character.isLetterOrDigit(prev) && Character.isLetterOrDigit(curr)) {
                if (curr - prev == 1) {
                    asc++;
                    desc = 1;
                } else if (prev - curr == 1) {
                    desc++;
                    asc = 1;
                } else {
                    asc = 1;
                    desc = 1;
                }
                if (asc >= 4 || desc >= 4) {
                    return true;
                }
            } else {
                asc = 1;
                desc = 1;
            }
        }
        for (String row : KEYBOARD_ROWS) {
            String reversed = new StringBuilder(row).reverse().toString();
            for (int i = 0; i + 4 <= row.length(); i++) {
                if (lower.contains(row.substring(i, i + 4)) || lower.contains(reversed.substring(i, i + 4))) {
                    return true;
                }
            }
        }
        return false;
    }

    private static StrengthLevel classify(double entropyBits) {
        if (entropyBits < 36.0) {
            return StrengthLevel.VERY_WEAK;
        }
        if (entropyBits < 56.0) {
            return StrengthLevel.WEAK;
        }
        if (entropyBits < 72.0) {
            return StrengthLevel.FAIR;
        }
        if (entropyBits < 100.0) {
            return StrengthLevel.STRONG;
        }
        return StrengthLevel.VERY_STRONG;
    }

    private static String estimateCrackTimeKey(double entropyBits) {
        if (entropyBits <= 1.0) {
            return "generator.crack.instant";
        }
        // Expected guesses = 2^(H-1) at 10^10 offline GPU guesses/sec.
        double log10Seconds = (entropyBits - 1.0) * Math.log10(2.0) - Math.log10(OFFLINE_GUESSES_PER_SECOND);
        if (log10Seconds < 0.0) {
            return "generator.crack.instant";
        }
        double seconds = Math.pow(10.0, Math.min(log10Seconds, 30.0));
        if (seconds < 60.0) {
            return "generator.crack.seconds";
        }
        if (seconds < 3600.0) {
            return "generator.crack.minutes";
        }
        if (seconds < 86_400.0) {
            return "generator.crack.hours";
        }
        if (seconds < 2_592_000.0) {
            return "generator.crack.days";
        }
        if (seconds < 31_536_000.0) {
            return "generator.crack.months";
        }
        if (seconds < 3_153_600_000.0) {
            return "generator.crack.years";
        }
        return "generator.crack.centuries";
    }

    private static double log2(double value) {
        return Math.log(value) / LOG2;
    }

    public enum StrengthLevel {
        VERY_WEAK,
        WEAK,
        FAIR,
        STRONG,
        VERY_STRONG
    }

    public record StrengthReport(
            StrengthLevel level,
            double entropyBits,
            int length,
            int charsetSize,
            boolean hasUpper,
            boolean hasLower,
            boolean hasDigits,
            boolean hasSpecial,
            String crackTimeKey,
            List<String> issueKeys
    ) {
        public StrengthReport {
            issueKeys = List.copyOf(issueKeys);
        }

        public double progress() {
            return switch (level) {
                case VERY_WEAK -> length == 0 ? 0.0 : 0.16;
                case WEAK -> 0.36;
                case FAIR -> 0.58;
                case STRONG -> 0.80;
                case VERY_STRONG -> 1.0;
            };
        }
    }
}
