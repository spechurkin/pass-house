package com.passhouse.crypto;

import com.passhouse.crypto.PasswordGenerator.PassphraseOptions;
import com.passhouse.crypto.PasswordGenerator.PassphraseSeparator;
import com.passhouse.crypto.PasswordGenerator.PasswordOptions;
import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;

final class PasswordGeneratorTest {

    private static boolean canSegmentWords(String phrase, int count, Set<String> dict) {
        String[] parts = phrase.split("-");
        Set<Integer> reachable = new HashSet<>();
        reachable.add(0);
        for (int w = 0; w < count; w++) {
            Set<Integer> next = new HashSet<>();
            for (int start : reachable) {
                for (int end = start + 1; end <= parts.length; end++) {
                    String joined = String.join("-", java.util.Arrays.copyOfRange(parts, start, end));
                    if (dict.contains(joined)) {
                        next.add(end);
                    }
                }
            }
            reachable = next;
        }
        return reachable.contains(parts.length);
    }

    @Test
    void generatesPasswordsStrictlyWithinAllowedAlphabetAndLength() {
        for (boolean excludeAmbiguous : new boolean[]{false, true}) {
            for (boolean includeSpecial : new boolean[]{false, true}) {
                PasswordOptions opts = PasswordOptions.fromClasses(
                        32, true, true, true, includeSpecial, excludeAmbiguous);
                String allowed = opts.allowedChars();
                for (int i = 0; i < 10; i++) {
                    String generated = PasswordGenerator.generate(opts);
                    assertEquals(32, generated.length());
                    for (int c = 0; c < generated.length(); c++) {
                        char ch = generated.charAt(c);
                        assertTrue(allowed.indexOf(ch) >= 0, "Unexpected char outside allowed set: " + ch);
                        if (excludeAmbiguous) {
                            assertTrue(PasswordGenerator.AMBIGUOUS.indexOf(ch) < 0, "Ambiguous char leaked: " + ch);
                        }
                    }
                }
            }
        }
    }

    @Test
    void deduplicatesAllowedCharsAndGivesEverySymbolEqualWeight() {
        // Passing skewed duplicates ("aaaaaaaab") must deduplicate to "ab" so both have equal 50/50 weight.
        PasswordOptions opts = new PasswordOptions(4000, "aaaaaaaabbb");
        assertEquals("ab", opts.allowedChars());

        String generated = PasswordGenerator.generate(opts);
        assertEquals(4000, generated.length());
        long countA = generated.chars().filter(ch -> ch == 'a').count();
        long countB = generated.chars().filter(ch -> ch == 'b').count();
        assertEquals(4000, countA + countB);
        // For N=4000 fair coin flips, std dev = 31.6; 1700..2300 is >9 sigma safety margin.
        assertTrue(countA >= 1700 && countA <= 2300, "Expected ~50/50 equal weight, got countA=" + countA);
    }

    @Test
    void supportsArbitraryCustomAlphabetIncludingUnicode() {
        PasswordOptions custom = new PasswordOptions(24, "0123456789ABCDEFЖ№");
        String generated = PasswordGenerator.generate(custom);
        assertEquals(24, generated.length());
        for (int i = 0; i < generated.length(); i++) {
            assertTrue(custom.allowedChars().indexOf(generated.charAt(i)) >= 0);
        }
    }

    @Test
    void rejectsInvalidLengthsAndEmptyAlphabets() {
        assertThrows(IllegalArgumentException.class, () -> PasswordGenerator.generate(new PasswordOptions(3, "abc")));
        assertThrows(IllegalArgumentException.class, () -> PasswordGenerator.generate(new PasswordOptions(4097, "abc")));
        assertThrows(IllegalArgumentException.class, () -> PasswordGenerator.generate(new PasswordOptions(12, "")));
        assertThrows(IllegalArgumentException.class, () -> PasswordGenerator.generate(new PasswordOptions(12, "\r\n")));
    }

    @Test
    void loadsFullUniqueEffWordlist() {
        List<String> words = PasswordGenerator.effWordlist();
        assertEquals(7776, words.size());
        assertEquals(7776, new HashSet<>(words).size());
    }

    @Test
    void generatesPassphrasesWithOptionsAndValidBounds() {
        Set<String> dict = new HashSet<>(PasswordGenerator.effWordlist());

        String defaultPhrase = PasswordGenerator.generatePassphrase(PassphraseOptions.defaults());
        assertTrue(defaultPhrase.length() >= 8);
        assertTrue(canSegmentWords(defaultPhrase, 6, dict));

        PassphraseOptions custom = new PassphraseOptions(4, PassphraseSeparator.UNDERSCORE, true, true);
        String formatted = PasswordGenerator.generatePassphrase(custom);
        String[] parts = formatted.split("_");
        assertEquals(4, parts.length);
        assertTrue(formatted.chars().anyMatch(Character::isDigit));
        for (String part : parts) {
            assertTrue(Character.isUpperCase(part.charAt(0)), "Word should be capitalized: " + part);
        }

        assertThrows(IllegalArgumentException.class, () -> PasswordGenerator.generatePassphrase(
                new PassphraseOptions(1, PassphraseSeparator.HYPHEN, false, false)));
        assertThrows(IllegalArgumentException.class, () -> PasswordGenerator.generatePassphrase(
                new PassphraseOptions(129, PassphraseSeparator.HYPHEN, false, false)));
    }
}
