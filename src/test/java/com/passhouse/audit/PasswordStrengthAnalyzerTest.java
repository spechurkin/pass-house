package com.passhouse.audit;

import com.passhouse.audit.PasswordStrengthAnalyzer.StrengthLevel;
import com.passhouse.audit.PasswordStrengthAnalyzer.StrengthReport;
import com.passhouse.crypto.PasswordGenerator;
import com.passhouse.crypto.PasswordGenerator.PassphraseOptions;
import com.passhouse.crypto.PasswordGenerator.PasswordOptions;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

final class PasswordStrengthAnalyzerTest {

    @Test
    void ratesEmptyAndTrivialPasswordsAsVeryWeakWithIssues() {
        StrengthReport empty = PasswordStrengthAnalyzer.analyze("");
        assertEquals(StrengthLevel.VERY_WEAK, empty.level());
        assertEquals(0.0, empty.entropyBits());

        StrengthReport repeated = PasswordStrengthAnalyzer.analyze("aaaaaaaaaaaa");
        assertEquals(StrengthLevel.VERY_WEAK, repeated.level());
        assertTrue(repeated.issueKeys().contains("generator.issue.repeated_chars"));

        StrengthReport seq = PasswordStrengthAnalyzer.analyze("qwerty1234");
        assertTrue(seq.level() == StrengthLevel.VERY_WEAK || seq.level() == StrengthLevel.WEAK);
        assertTrue(seq.issueKeys().contains("generator.issue.sequential_pattern"));
        assertTrue(seq.issueKeys().contains("generator.issue.too_short"));
    }

    @Test
    void ratesGeneratedStrongPasswordsAndPassphrasesAccurately() {
        PasswordOptions defaultOpts = PasswordOptions.defaults();
        String strong = PasswordGenerator.generate(defaultOpts);
        StrengthReport charReport = PasswordStrengthAnalyzer.analyze(strong, defaultOpts.allowedChars().length());
        assertEquals(StrengthLevel.VERY_STRONG, charReport.level());
        assertTrue(charReport.entropyBits() >= 100.0);
        assertEquals("generator.crack.centuries", charReport.crackTimeKey());

        StrengthReport binaryReport = PasswordStrengthAnalyzer.analyze("01011010011010100101", 2);
        assertEquals(StrengthLevel.VERY_WEAK, binaryReport.level());
        assertEquals(20.0, binaryReport.entropyBits(), 0.01);
        assertTrue(binaryReport.issueKeys().contains("generator.issue.low_variety"));

        PassphraseOptions sixWords = PassphraseOptions.defaults();
        String phrase = PasswordGenerator.generatePassphrase(sixWords);
        StrengthReport phraseReport = PasswordStrengthAnalyzer.analyze(phrase, sixWords);
        assertEquals(StrengthLevel.STRONG, phraseReport.level());
        assertTrue(phraseReport.entropyBits() > 75.0 && phraseReport.entropyBits() < 80.0);
        assertTrue(phraseReport.issueKeys().isEmpty());

        PassphraseOptions twoWords = new PassphraseOptions(2, PasswordGenerator.PassphraseSeparator.HYPHEN, false, false);
        StrengthReport weakPhrase = PasswordStrengthAnalyzer.analyze(PasswordGenerator.generatePassphrase(twoWords), twoWords);
        assertEquals(StrengthLevel.VERY_WEAK, weakPhrase.level());
        assertTrue(weakPhrase.issueKeys().contains("generator.issue.few_words"));
    }
}
